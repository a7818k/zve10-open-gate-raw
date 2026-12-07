# E2712 - Imola encoder DMAC handler table, encoder state-change logger and SDF EXEC logger replays

- **ID:** E2712
- **Date:** 2026-11-29
- **Status:** verified offline (bounded Unicorn replay of original code; no camera)
- **Claim:** Three Shard 9R residue tags (`IMLDMACAPI`, `ENCSTATE_I`, `EXEC`) have every instruction of their own functions replayed as original code from the original image, with no synthesized callee return. The logger 0x63d5ad58 runs as original code through its suppression branch, with the suppression byte at singleton+0x1908 set as constructed state (the E0776 SFD_IN_A_SAMPLE method). All three tags move from LOCATED to SPEC_READY.

## Provenance

Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Code was decoded with capstone (Thumb) linearly from each function entry named below; every address cited here is an instruction boundary in that decode. The replay uses Unicorn 2.1.4 under Python 3.14.5. Each run maps only the 4 KiB image pages that hold the declared code, literal pools and data words, plus a private stack page and a private buffer page filled with 0xcc. A hook rejects any fetch outside the declared code ranges, any read outside the declared ranges and any write outside the stack, the buffer and the declared writable words. Writes must be naturally aligned. Every run must end by returning to a synthetic LR sentinel with SP restored. The Phase 0 SQLite index (`call_edge`, `function`) served as a lead for call counts only.

Locating records, by current id on main:

- `IMLDMACAPI`: E1933 (`docs/evidence/1933-avcam-9r-jpeg-ctrl-iml-tags.md`, section "IMLDMACAPI -- IML DMA-channel handler registry"). E1933 also states that 0x64551e68 and 0x64385664 are zero-filled in the static image. That is right for 0x64385664 but not for 0x64551e68: the image holds the three words 0x639c7dd9, 0x639c7df5, 0x639c7e11 there. The replay below reads them from the image and checks them.
- `ENCSTATE_I`: no evidence record. It was located in the S9R shard note by commit 9424c7eb ("av-cam 9R: locate CORE1, DST, ENCSTATE_I, KickFOPD, NO_TRANS").
- `EXEC`: no evidence record. It was located in the S9R shard note by commit 33b42256 ("av-cam 9R: locate 7 tags (EXEC, GETPIN, NOTIFY, PANELEVF, PK, dda_jpg_*)"). The sibling `[SDF][RCV]` format in the same function was located by E0787. [E1967](1967-avcam-sfr-rc-sdf-diagnostic-contracts.md) replays the RCV tag in the same function.

Grading rule (the same words in E2711, E2712, E2713, E2715 and E2716): a tag is SPEC_READY only when every instruction of its own code runs as original code in a case with no synthesized callee return and no constructed callee result ([E0776](0776-avcam-display-sample-and-raw-geometry.md): "No logger return or external callback is synthesized"). A run may stop at the entry of a logger or of another callee whose body is outside the tag. Code after such a call counts only when it is shared code that a case without any synthesized return also executes (the E0776 FOPD continuation). Code reached only after a faked return keeps the tag DECOMPILED (E0776 DepthMap; [E1968](1968-avcam-restart-release-idt-setaf-sync-tags.md) idt_SetAF_sync). Constructed state is allowed, for example a set singleton guard word or the logger suppression byte at singleton+0x1908 that E0776 uses for SFD_IN_A_SAMPLE. Faked-return cases are kept only as labelled supporting evidence.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| IMLDMACAPI | Channel lookup 0x639c7e2c (channels 0..2 return a word of the three-word table at 0x64551e68; others log "no handler" and return 0) and setter 0x639c7e88 (writes {lookup result, r2} to r0[0..1]; channels 0..2 store r2 at 0x64385664+4*ch; others log "handler list shortage"; returns its r0 argument) | 14 | SPEC_READY |
| ENCSTATE_I | Wrapper 0x639ca99c: r1 == 13 returns without a call; otherwise one logger call with the event name for r3, the state names for r1 and r2, and the low byte of the word [[[r0]]], sign-extended | 7 | SPEC_READY |
| EXEC | Logger 0x636cb64c: r2 not equal to 0x0056000f or 0x00560013 selects the EXEC format; name from the callee 0x636cb38c for the halfword at r1+2, REQ ID halfword at r1+0xa, tail call to 0x63c154f4 | 24 (16 EXEC, 8 RCV) | SPEC_READY |

No callee return is synthesized in any case: the harness has no fake mechanism. Two constructed state values are written before each IMLDMACAPI and ENCSTATE_I case:

- The guard word 0x64386fac = 1. The callee 0x639d3d68 then takes its guard-set path: TST.W at 0x639d3d74, BNE 0x639d3d96 at 0x639d3d78, and LDR/ADD at 0x639d3d96/0x639d3d98 return r0 = 0x6438569c. Its guard-clear path (BL 0x639d3ba4 at 0x639d3d80, then MOVS/STR at 0x639d3d84/0x639d3d86 set the guard to 1, then BL 0x63ab27c4 at 0x639d3d92) is the first-call construction of a singleton shared by 4,293 Phase 0 call edges, not code of these tags, and is not run here (E0776: "Logger transport and first singleton construction remain separate dependencies.").
- The byte 0x64386fa4 (0x6438569c + 0x1908) = 1. The logger 0x63d5ad58 then runs as original code: it copies its stack arguments into a new frame and calls 0x639d3e04 (BL at 0x63d5ad78), which loads that byte (LDRB.W at 0x639d3e12), takes BNE 0x639d3f24 at 0x639d3e22, and returns through ADD.W SP / POP.W at 0x639d3f24/0x639d3f28 with r0 unchanged. 0x63d5ad58 then returns through ADD SP / POP at 0x63d5ad7c/0x63d5ad7e with r0 = 0x6438569c. The harness records the logger arguments at 0x63d5ad58 and lets execution continue.

Instruction coverage, printed and asserted by the snippet: 0x639c7e2c..0x639c7e7c 34/34, 0x639c7e88..0x639c7ed6 34/34, 0x639ca99c..0x639caa0c 46/46, 0x639ca908..0x639ca916 6/6, 0x639ca920..0x639ca92e 6/6, 0x63d5a0bc..0x63d5a0c2 3/3, the guard-set path of 0x639d3d68 (0x639d3d68..0x639d3d7a 8/8 and 0x639d3d96..0x639d3d9c 3/3), the logger 0x63d5ad58..0x63d5ad80 18/18, the suppressed path of 0x639d3e04 (0x639d3e04..0x639d3e24 11/11 and 0x639d3f24..0x639d3f2c 2/2), 0x636cb64c..0x636cb67e 21/21 and 0x63c154f4..0x63c154fc 4/4. The NOPs at 0x639c7ed6, 0x639ca916, 0x639ca92e and 0x636cb67e are padding before literal pools and are not counted.

## IMLDMACAPI

Lookup 0x639c7e2c (Phase 0 starts the function at 0x639c7e2e; one Phase 0 call edge, BL at 0x639c7e92 in 0x639c7e88). CMP r1,#2 at 0x639c7e2c precedes PUSH {r4,lr} at 0x639c7e2e and BLS 0x639c7e62 at 0x639c7e34, so the test is unsigned on the full 32-bit r1. For r1 <= 2, LDR/ADD at 0x639c7e62/0x639c7e64 form 0x64551e68, LDM.W at 0x639c7e66 copies its three words, STMDB at 0x639c7e70 writes them below SP+0x28, and LDR at 0x639c7e74 returns word r1. For r1 > 2, BL 0x639d3d68 at 0x639c7e36 gets the logger r0, then BL 0x63d5ad58 at 0x639c7e5a passes r1=0x68, r2=0, r3=6 and stack words (4, 0xffffffff, 0x63f45724 "enc/imola_enc_dmac_api.cpp", 0x25, 0x63f4573f "[IMLDMACAPI]no handler ch:%d", r1). MOVS r0,#0 at 0x639c7e5e and B 0x639c7e78 at 0x639c7e60 follow the logger return. The logger returns r0 = 0x6438569c in this replay, so r0 == 0 at the sentinel shows that this MOVS executed.

Setter 0x639c7e88 (one Phase 0 call edge, BL at 0x639cda04 in 0x639cd9fc). BL 0x639c7e2c at 0x639c7e92, CMP r5,#2 at 0x639c7e96, STM.W r4,{r0,r6} at 0x639c7e98, BLS 0x639c7ec8 at 0x639c7e9c. Channels 0..2: STR.W r6,[r3,r5,lsl #2] at 0x639c7ecc with r3 = 0x64385664 (LDR/ADD 0x639c7ec8/0x639c7eca). Other channels: BL 0x639d3d68 at 0x639c7e9e and BL 0x63d5ad58 at 0x639c7ec2 with line 0x37 and format 0x63f4575c "[IMLDMACAPI]handler list shortage ch:%d" (LDR/ADD 0x639c7eba/0x639c7ebc); the "no handler" call from the nested lookup comes first. Both paths return the setter's r0 argument (MOV r0,r4 at 0x639c7ed0).

Cases: lookup channels 0, 1, 2, 3, 4, 0x7fffffff, 0x80000000 and 0xffffffff (8); setter channels 0, 1, 2, 3, 0x80000000 and 0xffffffff (6).

A whole-image scan (BL, BLX, B.W, B<cond>.W, 16-bit B, B<cond> and CBZ encodings at every halfword; aligned data words equal to the address or address|1; 16-bit ADD Rd,PC preceded within 32 halfwords by an LDR-literal into Rd; MOVW/MOVT pairs) finds BL 0x639c7e2c at 0x639c7e92 and BL 0x639c7e88 at 0x639cda04 and no other reference to either entry. (It also reports a 16-bit B<cond> encoding at 0x639c7e7c, which is a literal-pool word after POP 0x639c7e7a, not an instruction.)

## ENCSTATE_I

Wrapper 0x639ca99c (Phase 0 starts the function at 0x639ca99e). The same whole-image scan finds one reference, BL 0x639ca99c at 0x63d57c36 in function 0x63d57c30 (the one Phase 0 call edge), and no reference to 0x639ca99e. CMP r1,#0xd at 0x639ca99c and BEQ 0x639caa06 at 0x639ca9ac (PUSH.W, MOV and SUB SP between them do not set flags). Otherwise: BL 0x639d3d68 at 0x639ca9ae; LDR r0,[r4] at 0x639ca9b4 and BL 0x63d5a0bc at 0x639ca9b6, which loads [[r0]] (LDR at 0x63d5a0bc and 0x63d5a0be); BL 0x639ca908 at 0x639ca9c0 with the original r3; BL 0x639ca920 at 0x639ca9ca with the original r1 and at 0x639ca9d4 with the original r2. All three loads of the chain are word loads; SXTB.W at 0x639ca9dc sign-extends the low byte of the word [[[r0]]]. 0x639ca908 and 0x639ca920 load a table pointer from GOT words 0x645a6988 and 0x645aa184 and return word r1 of it (LDR.W r0,[r3,r1,lsl #2] at 0x639ca910 and 0x639ca928) with no bound check. The static GOT words point at 0x64551e74 (21 words, each pointing at a string; word 0 "resource_video_enc_open_param_t", word 20 "INITIAL_EVENT") and 0x64551ec8 (words 0..14 point at strings; word 13 is "INITIAL_PSEUDO", word 14 "ERROR"; word 15 does not point at an ASCII string). BL 0x63d5ad58 at 0x639caa02 passes r0 = 0x6438569c, r1=0x68, r2=2, r3=1 and stack words (4, sign-extended byte, 0x63f46601 "enc/imola_enc_state_i.cpp", 0x39, 0x63f4661b "[ENCSTATE_I][EVENT:%s][STATE:%s -> %s]", event name, state name for r1, state name for r2). ADD SP,#0x24 at 0x639caa06 and POP.W at 0x639caa08 are the BEQ target and run in the r1 == 13 cases with no call; in the other cases they also run after the original logger return. The wrapper does not write r0 after the logger, so it returns the logger's r0 (0x6438569c here), and r0 unchanged when r1 == 13.

Cases (r1, r2, r3): (0,1,0), (3,4,6), (12,0,19), (13,3,2), (13,14,0), (14,13,20), (1,13,12), with byte 0x80 or 0x7f. Indices outside 0..14 (states) and 0..20 (events) are out of scope: the code reads table+4*index without a bound, event word 21 is already word 0 of the state table, and state word 15 does not point at an ASCII string.

## EXEC

Logger 0x636cb64c (Phase 0 starts the function at 0x636cb64e). The same whole-image scan finds one reference, BL 0x636cb64c at 0x636cb81c in 0x636cb6e4 (the one Phase 0 call edge), itself called at 0x636cba92 from 0x636cb984. LDR r3,[pc,#0x30] at 0x636cb64c loads 0x0056000f; CMP r2,r3 at 0x636cb650 with BEQ 0x636cb65e at 0x636cb656, then ADDS r3,#4 and CMP at 0x636cb658/0x636cb65a with BNE 0x636cb66a at 0x636cb65c. LDRH r0,[r1,#2] at 0x636cb654 is the argument of BL 0x636cb38c (0x636cb65e on the RCV path, 0x636cb66a on the EXEC path). EXEC path: LDR/ADD at 0x636cb670/0x636cb672 form 0x63ecb477 "[SDF][EXEC] MSG ID: %s REQ ID: %d". The paths join at LDRH r2,[r4,#0xa] at 0x636cb674, POP.W at 0x636cb676 and B.W 0x63c154f4 at 0x636cb67a. In this image 0x63c154f4 is PUSH {r0-r3}; MOVS r0,#0; ADD SP,#0x10; BX LR. It is replayed as original code (as in E0776), and the snippet reads the format, name and REQ ID from the four words it pushes. No callee return is synthesized for EXEC: 0x636cb38c and 0x63c154f4 both run as original code.

The callee 0x636cb38c is replayed as original code for message IDs 1 ("MSG_ID_SDF_PAINT_IMAGE"), 2 ("MSG_ID_SDF_COPY_IMAGE"), 0x206 ("MSG_ID_SDF_THM_ENCODE") and 0xfffe ("Unknown Msg Id."). Its other cases are out of scope: it is a shared ID-to-name switch with 4 Phase 0 call edges (0x636a2572, 0x636a2846, 0x636cb65e, 0x636cb66a), not EXEC code. Selectors: 0x0056000f and 0x00560013 (RCV), 0x00560010, 0x00560017, 0, 0xffffffff (EXEC), each with the four IDs.

### Standalone verification

From the checkout root, supply the locally extracted image and a Python environment with Unicorn. The snippet loads only the image path it is given and prints one line per case and one coverage line per span. It has no mechanism that synthesizes a callee return.

```sh
.venv/bin/python -I - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, BUF = 0x635c6000, 0x10000000, 0x10001000, 0x10002000
LOG_STUB = (0x63c154f4, 0x63c154fc)  # push {r0-r3}; movs r0,#0; add sp,#16; bx lr
GETTER = (0x639d3d68, 0x639d3db4)    # code + literal pool of the callee 0x639d3d68
GUARD = (0x64386fac, 0x64386fb0)     # word tested by TST #1 at 0x639d3d74 (constructed: 1)
SUPP = (0x64386fa4, 0x64386fa5)      # byte singleton 0x6438569c + 0x1908 (constructed: 1)
LOGGER = 0x63d5ad58
# logger 0x63d5ad58 and the suppressed path of its callee 0x639d3e04 (LDRB/CMP, BNE 0x639d3f24)
LOGGER_CODE = [(0x63d5ad58, 0x63d5ad80), (0x639d3e04, 0x639d3e26), (0x639d3f24, 0x639d3f2c)]
GOT = [(0x645a21e4 + 0xa574, 0x645a21e4 + 0xa578), (0x645a21e4 + 0x4808, 0x645a21e4 + 0x480c)]
ARGREGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
EXECUTED = set()
word = lambda a: unpack("<I", data[a - BASE:a - BASE + 4])[0]
BUILT = [(GUARD[0], pack("<I", 1)), (SUPP[0], b"\x01")]

def cstr(a):
    return data[a - BASE:data.index(b"\0", a - BASE)].decode("ascii")

def run(entry, args, code, reads=(), writes=(), init=(), count=2000):
    """Run original Thumb code from entry until it returns to SENT. No callee return is
    synthesized: every instruction executed is original image code. Arrivals at the logger
    entry are recorded (r0..r3 and eight stack words) and execution continues into it."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    ranges = list(code) + list(reads) + list(writes)
    for page in sorted({p for s, e in ranges for p in range(s & ~0xfff, e, 0x1000)}):
        vm.mem_map(page, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    for page in (STACK, BUF):
        vm.mem_map(page, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(page, b"\xcc" * 0x1000)
    for addr, blob in init:
        vm.mem_write(addr, blob)
    for reg, val in zip(ARGREGS, args):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    calls, stops = [], []
    inside = lambda a, n, rs: any(s <= a and a + n <= e for s, e in rs)

    def on_code(vm, pc, n, _):
        assert inside(pc, n, code), hex(pc)
        EXECUTED.add(pc)
        if pc == LOGGER:
            sp = vm.reg_read(UC_ARM_REG_SP)
            calls.append((pc, tuple(vm.reg_read(r) for r in ARGREGS),
                          unpack("<8I", vm.mem_read(sp, 32))))

    def on_read(vm, acc, a, n, v, _):
        assert inside(a, n, [(STACK, STACK + 0x1000), (BUF, BUF + 0x1000)] + list(code) + list(reads)), hex(a)

    def on_write(vm, acc, a, n, v, _):
        assert a % min(n, 4) == 0, hex(a)
        assert inside(a, n, [(STACK, STACK + 0x1000), (BUF, BUF + 0x1000)] + list(writes)), hex(a)

    def on_bad(vm, kind, a, n, v, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and a == SENT, (kind, hex(a))
        stops.append(a)
        return False

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, on_bad)
    try:
        vm.emu_start(entry | 1, 0, count=count)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert stops == [SENT] and vm.reg_read(UC_ARM_REG_SP) == STACK + 0x800
    return vm, calls

def out(*a):
    print(*a)

# ---------------- IMLDMACAPI ----------------
FILE_D, NOH, SHORT = 0x63f45724, 0x63f4573f, 0x63f4575c
TBL, SLOTS = (0x64551e68, 0x64551e74), (0x64385664, 0x64385670)
LOOKUP = [(0x639c7e2c, 0x639c7e88)]
REG = [(0x639c7e88, 0x639c7ee4)] + LOOKUP
out("IMLDMACAPI table", [hex(word(0x64551e68 + 4 * i)) for i in range(3)], cstr(FILE_D))
for ch in (0, 1, 2, 3, 4, 0x7fffffff, 0x80000000, 0xffffffff):
    vm, calls = run(0x639c7e2c, (0x5a5a5a5a, ch, 0x77), LOOKUP + [GETTER] + LOGGER_CODE,
                    reads=[TBL, GUARD, SUPP] + GOT, init=BUILT)
    r0 = vm.reg_read(UC_ARM_REG_R0)
    out("lookup ch=%#x -> r0=%#x" % (ch, r0),
        [(hex(pc), [hex(x) for x in rg], [hex(x) for x in st[:6]]) for pc, rg, st in calls])
    if ch <= 2:
        assert r0 == word(0x64551e68 + 4 * ch) and calls == []
    else:
        (pc, rg, st), = calls
        assert r0 == 0 and rg == (0x6438569c, 0x68, 0, 6)
        assert st[:6] == (4, 0xffffffff, FILE_D, 0x25, NOH, ch)
for ch in (0, 1, 2, 3, 0x80000000, 0xffffffff):
    vm, calls = run(0x639c7e88, (BUF + 0x40, ch, 0x13572468), REG + [GETTER] + LOGGER_CODE,
                    reads=[TBL, GUARD, SUPP, SLOTS] + GOT, writes=[SLOTS],
                    init=BUILT + [(SLOTS[0], bytes(12))])
    r0 = vm.reg_read(UC_ARM_REG_R0)
    pair = unpack("<2I", vm.mem_read(BUF + 0x40, 8))
    slots = unpack("<3I", vm.mem_read(SLOTS[0], 12))
    out("register ch=%#x -> r0=%#x out=%s slots=%s logs=%s" % (ch, r0, [hex(x) for x in pair], [hex(x) for x in slots],
        [(hex(c[1][0]), hex(c[2][2]), hex(c[2][3]), hex(c[2][4]), hex(c[2][5])) for c in calls]))
    assert r0 == BUF + 0x40
    if ch <= 2:
        assert pair == (word(0x64551e68 + 4 * ch), 0x13572468) and calls == []
        assert slots == tuple(0x13572468 if i == ch else 0 for i in range(3))
    else:
        assert pair == (0, 0x13572468) and slots == (0, 0, 0)
        assert [c[2][4] for c in calls] == [NOH, SHORT] and [c[2][3] for c in calls] == [0x25, 0x37]
        assert [c[2][5] for c in calls] == [ch, ch]

# ---------------- ENCSTATE_I ----------------
WRAP = [(0x639ca99c, 0x639caa14), (0x639ca908, 0x639ca938), (0x63d5a0bc, 0x63d5a0c2)]
EVT, ST = 0x64551e74, 0x64551ec8
EVT_GOT, ST_GOT = (0x645a6988, 0x645a698c), (0x645aa184, 0x645aa188)
FMT_E, FILE_E = 0x63f4661b, 0x63f46601
out("ENCSTATE_I", cstr(FILE_E), cstr(FMT_E))
cases = [(0, 1, 0), (3, 4, 6), (12, 0, 19), (13, 3, 2), (13, 14, 0), (14, 13, 20), (1, 13, 12)]
for frm, to, ev in cases:
    byte = 0x80 if frm % 2 == 0 else 0x7f
    obj = pack("<I", BUF + 0x10) + b"\0" * 12 + pack("<I", BUF + 0x20) + b"\0" * 12 + pack("<I", byte)
    vm, calls = run(0x639ca99c, (BUF, frm, to, ev), WRAP + [GETTER] + LOGGER_CODE,
                    reads=[(EVT, EVT + 4 * 21), (ST, ST + 4 * 15), EVT_GOT, ST_GOT, GUARD, SUPP] + GOT,
                    init=BUILT + [(BUF, obj)])
    r0 = vm.reg_read(UC_ARM_REG_R0)
    if frm == 13:
        assert calls == [] and r0 == BUF
        out("encstate from=%d -> no call, r0=%#x" % (frm, r0))
        continue
    (pc, rg, st), = calls
    assert pc == LOGGER and rg == (0x6438569c, 0x68, 2, 1) and r0 == 0x6438569c
    assert st[:5] == (4, 0xffffff80 if byte == 0x80 else 0x7f, FILE_E, 0x39, FMT_E)
    assert st[5:] == (word(EVT + 4 * ev), word(ST + 4 * frm), word(ST + 4 * to))
    out("encstate from=%d to=%d ev=%d sp+4=%#x -> [EVENT:%s][STATE:%s -> %s] r0=%#x" % (frm, to, ev, st[1], cstr(st[5]), cstr(st[6]), cstr(st[7]), r0))

# ---------------- EXEC ----------------
SDF = [(0x636cb64c, 0x636cb68c), (0x636cb38c, 0x636cb64c), LOG_STUB]
RCV, EXEC = 0x63ecb455, 0x63ecb477
for sel in (0x0056000f, 0x00560013, 0x00560010, 0x00560017, 0, 0xffffffff):
    for mid in (1, 2, 0x206, 0xfffe):
        msg = pack("<HHHHHH", 0, mid, 0, 0, 0, 0xbeef)
        vm, calls = run(0x636cb64c, (0x11111111, BUF, sel, 0x22222222), SDF, init=[(BUF, msg)])
        r0 = vm.reg_read(UC_ARM_REG_R0)
        stack = unpack("<4I", vm.mem_read(STACK + 0x800 - 0x10, 16))
        assert r0 == 0 and calls == []
        fmt, name, req = stack[0], stack[1], stack[2]
        assert fmt == (RCV if sel in (0x0056000f, 0x00560013) else EXEC) and req == 0xbeef
        out("sdf sel=%#x id=%#x -> %s | %s | %d" % (sel, mid, cstr(fmt), cstr(name), req))

# ---------------- coverage of every instruction in each span ----------------
def insns(start, end):
    pcs, pc = [], start
    while pc < end:
        pcs.append(pc)
        hw = unpack("<H", data[pc - BASE:pc - BASE + 2])[0]
        pc += 4 if hw >> 11 in (0x1d, 0x1e, 0x1f) else 2
    assert pc == end
    return pcs
for name, s_, e_ in (("IMLDMACAPI lookup", 0x639c7e2c, 0x639c7e7c), ("IMLDMACAPI register", 0x639c7e88, 0x639c7ed6),
                    ("ENCSTATE_I wrapper", 0x639ca99c, 0x639caa0c), ("event name lookup", 0x639ca908, 0x639ca916),
                    ("state name lookup", 0x639ca920, 0x639ca92e), ("word chain load", 0x63d5a0bc, 0x63d5a0c2),
                    ("getter 0x639d3d68 guard-set path", 0x639d3d68, 0x639d3d7a),
                    ("getter 0x639d3d68 return block", 0x639d3d96, 0x639d3d9c),
                    ("logger 0x63d5ad58", 0x63d5ad58, 0x63d5ad80),
                    ("logger callee 0x639d3e04 entry", 0x639d3e04, 0x639d3e24),
                    ("logger callee 0x639d3e04 suppressed exit", 0x639d3f24, 0x639d3f2c),
                    ("SDF RCV/EXEC logger", 0x636cb64c, 0x636cb67e), ("logger stub", 0x63c154f4, 0x63c154fc)):
    pcs = insns(s_, e_)
    missed = [hex(p) for p in pcs if p not in EXECUTED]
    out("coverage %s %#x..%#x: %d/%d" % (name, s_, e_, len(pcs) - len(missed), len(pcs)), missed)
    assert not missed
PYTHON
```

## Receipts

Two runs of the snippet exit with status 0 and print 60 lines. The stdout SHA-256 is `0de1455de56a0f9567bb3e29a579cf0ac82aafedb0f39ffbe3edfbaa819280eb` in both runs. The script text between the heredoc markers has SHA-256 `7c474bded1dd4ee489e5add0d40adc10ef65afa250c59e7bb2737c2d547459c7`.

Supporting evidence, superseded and not used for the grade: the first version of this record (an unmerged draft; stdout SHA-256 `b6de5d5b2de2eb74a13a851d0e926a27f25a303ec847108ffb9fd5761ee1b55e`, 61 lines) gave 0x63d5ad58, 0x639d3ba4 and 0x63ab27c4 faked returns. A review found that the IMLDMACAPI code after the logger (0x639c7e5e/0x639c7e60 and the setter arm 0x639c7e9e..0x639c7ec6) then ran only behind a faked return, so that version did not meet the rule above. The run above replaces it.

## Assumptions

- The tables and GOT words at 0x64551e68, 0x64551e74, 0x64551ec8, 0x645a6988, 0x645aa184, 0x645a21e4+0xa574 and 0x645a21e4+0x4808 hold their static image values at run time. No writer to them was searched for.
- Constructed state: the guard word 0x64386fac = 1 (the packaged image holds 0) and the suppression byte 0x64386fa4 = 1. The replay does not show when the camera sets either. With the suppression byte clear, 0x639d3e04 continues past 0x639d3e24 into code that is not replayed here.
- Constructed inputs (the object chain at the private buffer, the message buffer) stand in for runtime state.

## Not established

- The logger body beyond its suppression branch, what its arguments 0x68, 2/0, 1/6 and the leading stack word 4 select, whether a message is emitted when the suppression byte is clear, and who sets that byte.
- What the three handler words at 0x64551e68 do, which hardware channels indices 0..2 are, and who reads the slots at 0x64385664.
- What the encoder state machine is, which callers pass which states and events, and why state index 13 suppresses the log.
- The meaning of the selectors 0x0056000f and 0x00560013, and the SDF message layout beyond the halfwords at +2 and +0xa, and callers above 0x636cb984.
- The bodies of 0x639d3ba4 and 0x63ab27c4 (first-call path of 0x639d3d68).
