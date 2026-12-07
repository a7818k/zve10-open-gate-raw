# E2705 - GetRelKeyGroup lookup and two LiroSeq parameter-check tags

2026-11-29. Three S9R residue tags whose code is small enough to replay in full. Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. GetRelKeyGroup was LOCATED by the shard-note commit 41e4c026, which has no evidence record; before this record no evidence record cited the name GetRelKeyGroup or the entry 0x638a384c (grep of `docs/evidence/*.md`). DetectPowerOffFactor and FallDetectionMode are already DECOMPILED on main by [E1947](1947-avcam-three-status-field-comparisons.md) ("Three saved status-field comparisons"), from replays of 0x63bd8a78 and 0x63bd911c that begin at entry+10, after the getter call, and stop before either epilogue. This record does not change their shard state or notes; for them it adds only the execution described in their section below. The two checkers belong to the LiroSeq checker family that [E0770](0770-avcam-white-balance-diagnostics.md) and [E1795](1795-avcam-face-setting-diagnostics.md) describe: the same context getter 0x63be0c7c, the same row dispatcher and the same `cur:%d req:%d` format.

Instructions were decoded with capstone from each function's first instruction (0x638a384c, 0x63bd8a78, 0x63bd911c, 0x63be0c7c, and the dispatchers 0x63be0cd4 and 0x63be0c88). Replay uses Unicorn. Only original code pages are mapped and executable, and a code hook restricts execution to the listed function windows. Reads are allowed only from the stack, the function's own literal words and private state. Writes are allowed only to the stack. Each run is capped at 64 instructions. The synthetic return sentinel 0x10001000 and the logger entry 0x6393ff0c are left unmapped, so they are the only accepted stops. For GetRelKeyGroup only, the code after the logger call is replayed by modelling the logger as an AAPCS callee that returns. This faked return clobbers r0-r3 and r12 with 0xa5a5a5a5 and resumes at the original return address. No logger code runs.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| GetRelKeyGroup | Type range check, 6-bit group mask lookup and out-of-range diagnostic; the return of 1 after the diagnostic only after a faked logger return | 26 | DECOMPILED |
| DetectPowerOffFactor | Marker gate, full-width u32 current word at context+0x870 compared with the request byte at +8, diagnostic tail-branch | 180 | DECOMPILED (unchanged, E1947) |
| FallDetectionMode | Same shape with the current word at context+0x874 | 180 | DECOMPILED (unchanged, E1947) |

## GetRelKeyGroup

The function starts at 0x638a384c with CMP r1,#5, which comes before the PUSH {r3,lr} at 0x638a384e. Phase 0 indexes the function at 0x638a384e (42 bytes), but both Phase 0 call edges target 0x638a384c. Those calls are BL at 0x638a38ae in the Phase 0 function 0x638a3878 (r1 = LDRB [r4,#8] at 0x638a38a8, MOV r1,r6 at 0x638a38ac) and BL at 0x63d1f482 in the Phase 0 function 0x63d1f472 (r1 = LDRB [r1,#8] at 0x63d1f478, MOV r1,r4 at 0x63d1f480). Both callers compare the result with 0 and then 1 (0x638a38b4/0x638a38b8 and 0x63d1f486/0x63d1f48a). No other reference to the entry was found by whole-image scans. They covered BL, B.W and BLX encodings at every halfword, data words at any byte alignment with and without the Thumb bit, MOVW/MOVT pairs, and PIC pairs: every 4-aligned word tested as a literal for an ADD Rd,PC at the address it implies, confirmed by a 16-bit LDR or 32-bit LDR.W literal load into the same register within 4,100 bytes before it. The PIC scan found nothing for 0x638a384d. Its only candidate for 0x638a384c, LDR at 0x63899dc2 with ADD at 0x6389ad00, is false: r3 is written 336 times between them.

- BHI at 0x638a3850 sends any unsigned r1 above 5 to 0x638a3864.
- For r1 <= 5, MOVS r2,#1 and LSL.W r3,r2,r1 (0x638a3852/0x638a3854) form `1 << r1`.
- ANDS r0,r3,#0x22 at 0x638a3858 is nonzero for r1 = 1 or 5. BNE at 0x638a385c goes to MOV r0,r2 at 0x638a3870, which returns 1.
- TST.W r3,#0x1d at 0x638a385e is nonzero for r1 = 0, 2, 3 or 4. BNE at 0x638a3862 goes to POP at 0x638a3872 with r0 = 0 from the ANDS, which returns 0.
- The fall-through from 0x638a3862 into the diagnostic cannot happen for r1 <= 5, because 0x22 | 0x1d = 0x3f covers bits 0..5. The replay agrees: no in-range value reached the logger.
- In the out-of-range path, LDR r0,[pc,#0xc] at 0x638a3864 loads the literal word 0x0066206e at 0x638a3874. ADD r0,pc at 0x638a3866 gives 0x638a386a + 0x66206e = 0x63f058d8, the string "FW: [GetRelKeyGroup] Undefined REL_KEY_TYPE %d". BL at 0x638a3868 calls 0x6393ff0c with r1 still equal to the full 32-bit type argument. After the call, MOVS r0,#1 at 0x638a386c and POP at 0x638a386e return 1.
- The incoming r0 is overwritten on every path.

The replay covers types 0..7, 0x20, 0x100, 0x7fffffff, 0x80000000 and 0xffffffff, each with incoming r0 = 0 and r0 = 0x12345678 (26 runs). Results:

- Types 0, 2, 3 and 4 return 0. Types 1 and 5 return 1.
- All 14 out-of-range runs stop at 0x6393ff0c with r0 = 0x63f058d8, r1 = the type and LR = 0x638a386d. After the faked return, each run reaches the sentinel with r0 = 1.
- Every run restores SP and r4-r11.

Because both callers load r1 with LDRB, values 6..255 are the out-of-range inputs they can pass. The values above 0xff are tested only to show the full-width unsigned comparison.

Grade: DECOMPILED. MOVS r0,#1 at 0x638a386c and POP at 0x638a386e follow the logger call and are unique to the out-of-range path; the in-range returns (MOV r0,r2 / POP at 0x638a3870/0x638a3872) do not share them. They run here only after the faked logger return. [E0776](0776-avcam-display-sample-and-raw-geometry.md) synthesizes no logger return and keeps DepthMap DECOMPILED for code after a logger return, so the 14 faked-return runs stay as labelled supporting evidence for the return of 1. Every other part of the function is covered without synthesis: BHI at 0x638a3850, BNE at 0x638a385c, BNE at 0x638a3862 and the infeasible fall-through. The grade would rise if the original 0x6393ff0c body (which calls 0x63ab877c, 0x63abea24 and 0x6393f794) ran to its return in the same replay.

## DetectPowerOffFactor and FallDetectionMode (additional evidence; DECOMPILED by E1947)

E1947 replays each checker from entry+10 to the instruction before either epilogue. This record adds the start at the true entry (PUSH, the BL to the context getter 0x63be0c7c executed as original code, and the CMP on r1), the executed bypass POP at 0x63bd8aa0 / 0x63bd9144, and the executed POP.W + B.W tail at 0x63bd8a98/0x63bd8a9c and 0x63bd913c/0x63bd9140 that ends at the logger stop. It also adds the packaged row words and their +9 byte for both row dispatchers (below). E1947 tests more request and saved-word values (5,120 cases per tag).

The two checkers have identical code apart from the context offset and the literal words:

| Tag | Entry | Current word | Format (literal, ADD pc) | Name (literal, ADD pc) | Row |
| --- | --- | --- | --- | --- | --- |
| DetectPowerOffFactor | 0x63bd8a78 | context+0x870 = 0x644084b0, LDR.W at 0x63bd8a86 | 0x63f801e4 (0x63bd8aa4, 0x63bd8a94) | 0x63f863f8 "CheckSetPowerOffDetect" (0x63bd8aa8, 0x63bd8a96) | 0x64577bf8 = (0x4097, 0x63be1521, 0, 0x63bd8a79) |
| FallDetectionMode | 0x63bd911c | context+0x874 = 0x644084b4, LDR.W at 0x63bd912a | 0x63f80acb (0x63bd9148, 0x63bd9138) | 0x63f86637 "CheckSetFallDetectionMode" (0x63bd914c, 0x63bd913a) | 0x64577d78 = (0x40b4, 0x63bdca3d, 0, 0x63bd911d) |

The steps below use the DetectPowerOffFactor addresses. FallDetectionMode has the same steps at +0x6a4.

1. PUSH {r4,r5,r6,lr} at 0x63bd8a78. The function saves r1 in r5 and r0 in r4, then calls BL 0x63be0c7c at 0x63bd8a7e.
2. That callee is LDR r0,[pc,#4] at 0x63be0c7c (literal word 0x00826fbe at 0x63be0c84), ADD r0,pc at 0x63be0c7e and BX LR. It returns 0x63be0c82 + 0x826fbe = 0x64407c40, the context base that E0770 and E1795 also give.
3. CMP r5,#1 / BNE at 0x63bd8a82/0x63bd8a84. Any r1 other than exactly 1, compared at full width, returns through POP {r4,r5,r6,pc} at 0x63bd8aa0 with r0 = 0x64407c40. Neither the current word nor the request byte is read on this path.
4. With r1 = 1, LDR.W r2,[r0,#0x870] reads the full u32 current word. LDRB r3,[r4,#8] at 0x63bd8a8a reads the request byte zero-extended. CMP/BEQ at 0x63bd8a8c/0x63bd8a8e return as in step 3 when they are equal. Neither value is normalized.
5. On a mismatch, the two LDR/ADD pairs at 0x63bd8a90..0x63bd8a96 set r0 to the format and r1 to the checker name. POP.W {r4,r5,r6,lr} at 0x63bd8a98 restores the caller's LR, and B.W at 0x63bd8a9c tail-branches to 0x6393ff0c with (r0,r1,r2,r3) = (format, name, current u32, request byte).

No code of the checker runs after the tail-branch, so the logger stop ends that path. Two row dispatchers index the 16-byte rows of the table 0x645773c8 and call the row's fourth word. In 0x63be0cd4, LDRB r1,[r5,#9] at 0x63be0d42, LDR r3,[r5,#0xc] at 0x63be0d44 and BLX r3 at 0x63be0d46 make the call, with r0 = the dispatcher's first argument (MOV r0,r4 at 0x63be0d3a). In 0x63be0c88, LDR r3,[r5,#0xc] at 0x63be0ca6, LDRB r1,[r5,#9] at 0x63be0ca8 and BLX r3 at 0x63be0caa make the call, with r0 = that dispatcher's second argument (MOV r0,r7 at 0x63be0c9e). Both packaged rows hold byte 0 at +9, so either packaged dispatch takes the return at step 3. This is the same marker-zero situation that E1795 records for its three rows. No reference to either entry other than these row words (0x64577c04 and 0x64577d84) was found by the whole-image scans described above, and Phase 0 has no call edge to either entry. The replay calls each checker directly from its entry and does not replay the dispatcher.

Each checker was replayed with marker r1 in {0, 1, 2, 0xff, 0x101}, a private current word in {0, 1, 2, 0xff, 0x100, 0xffffffff}, and a request byte in {0, 1, 2, 0x7f, 0x80, 0xff}, giving 180 runs per tag. Bytes +9..+11 of the request word were set to 0xee/0xdd/0xcc to show that only the byte at +8 is read. The context page is a private read-only page that holds only the chosen word. It is not the image contents at 0x64408000. Results per tag:

- The 144 runs with a marker other than 1 return with r0 = 0x64407c40 and read neither value.
- 4 marker-1 runs have equal values (0, 1, 2, 0xff) and return the same way.
- The other 32 marker-1 runs stop at 0x6393ff0c with LR = the sentinel and (r0..r3) = (format, name, current, request). The current word is passed unmodified, for example 0x100 and 0xffffffff.
- Every run restores SP and r4-r11.

Grade: these two tags stay DECOMPILED, as E1947 grades them on main. Every tag that cites the checker-family records is DECOMPILED in the shards: 5 tags citing E0770, 3 citing E1795 and 3 citing E1947, counted by a scan of every `docs/avcam-map/shards/*.json` note. E1795's checkers were also replayed on every path. This record does not set a new rule for the family.

## Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 `av-cam.bin` and a Python environment with Unicorn. The script loads the image from the path given as its argument and checks its length and SHA-256. It replays the complete case matrix above. A failing assertion exits non-zero.

```sh
python -I - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import *

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
base, stack, sentinel, req = 0x635c6000, 0x10000000, 0x10001000, 0x10002000
logger, getter, ctx = 0x6393ff0c, 0x63be0c7c, 0x64407c40
word = lambda va: unpack_from("<I", data, va - base)[0]
cstr = lambda va: data[va - base:data.index(b"\0", va - base)].decode()
SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
         UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)

def machine(code, reads, ctx_word=None):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({s & ~0xfff for s, e in code}):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - base:page - base + 4096])
    for page in (stack, req):
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    if ctx_word is not None:               # private context page, not image bytes
        off, val = ctx_word
        vm.mem_map(0x64408000, 4096, u.UC_PROT_READ)
        vm.mem_write(ctx + off, pack("<I", val))
    seen = []
    def on_code(m, pc, n, _):
        assert any(s <= pc and pc + n <= e for s, e in code), hex(pc)
    def on_read(m, k, addr, n, v, _):
        assert stack <= addr and addr + n <= stack + 4096 or any(
            s <= addr and addr + n <= e for s, e in reads), (hex(addr), n)
        seen.append((addr, n))
    def on_write(m, k, addr, n, v, _):
        assert stack <= addr and addr + n <= stack + 4096, hex(addr)
    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    return vm, seen

def go(vm, pc, stops):
    try:
        vm.emu_start(pc | 1, 0, count=64)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    pc = vm.reg_read(UC_ARM_REG_PC)
    assert pc in stops, hex(pc)
    return pc

def enter(vm, r0, r1):
    vm.reg_write(UC_ARM_REG_R0, r0); vm.reg_write(UC_ARM_REG_R1, r1)
    for i, r in enumerate(SAVED):
        vm.reg_write(r, 0x40000000 + i)
    vm.reg_write(UC_ARM_REG_SP, stack + 0x800)
    vm.reg_write(UC_ARM_REG_LR, sentinel | 1)

def callee_saved_ok(vm):
    return (vm.reg_read(UC_ARM_REG_SP) == stack + 0x800 and
            all(vm.reg_read(r) == 0x40000000 + i for i, r in enumerate(SAVED)))

# GetRelKeyGroup, entry 0x638a384c (CMP precedes the PUSH), body ends 0x638a3874.
assert word(0x638a3874) + 0x638a386a == 0x63f058d8
assert cstr(0x63f058d8) == "FW: [GetRelKeyGroup] Undefined REL_KEY_TYPE %d"
code, reads = [(0x638a384c, 0x638a3874)], [(0x638a3874, 0x638a3878)]
expect = {0: 0, 1: 1, 2: 0, 3: 0, 4: 0, 5: 1}
cases = list(range(6)) + [6, 7, 0x20, 0x100, 0x7fffffff, 0x80000000, 0xffffffff]
logs = 0
for r1 in cases:
    for r0 in (0, 0x12345678):
        vm, _ = machine(code, reads)
        enter(vm, r0, r1)
        pc = go(vm, 0x638a384c, (sentinel, logger))
        if r1 in expect:
            assert pc == sentinel and vm.reg_read(UC_ARM_REG_R0) == expect[r1]
        else:
            assert pc == logger and vm.reg_read(UC_ARM_REG_R0) == 0x63f058d8
            assert vm.reg_read(UC_ARM_REG_R1) == r1
            assert vm.reg_read(UC_ARM_REG_LR) == 0x638a386d
            logs += 1
            # faked return: the logger is modelled as an AAPCS callee that
            # clobbers r0-r3/r12 and returns to LR; no logger code runs.
            for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
                      UC_ARM_REG_R3, UC_ARM_REG_R12):
                vm.reg_write(r, 0xa5a5a5a5)
            assert go(vm, 0x638a386c, (sentinel,)) == sentinel
            assert vm.reg_read(UC_ARM_REG_R0) == 1
        assert callee_saved_ok(vm)
print("GetRelKeyGroup: %d cases; 0,2,3,4 -> 0; 1,5 -> 1; %d out-of-range -> logger(fmt,type) then 1"
      % (2 * len(cases), logs))

# LiroSeq checkers: (tag, entry, end, ctx offset, format, name, literal pc pairs)
checkers = [
    ("DetectPowerOffFactor", 0x63bd8a78, 0x63bd8aa2, 0x870, 0x63f801e4, 0x63f863f8),
    ("FallDetectionMode", 0x63bd911c, 0x63bd9146, 0x874, 0x63f80acb, 0x63f86637),
]
assert word(0x63be0c84) + 0x63be0c82 == ctx
for row, setting, entry in ((0x64577bf8, 0x4097, 0x63bd8a78), (0x64577d78, 0x40b4, 0x63bd911c)):
    w = unpack_from("<4I", data, row - base)
    assert w[0] == setting and w[3] == entry | 1 and data[row + 9 - base] == 0
for tag, entry, end, off, fmt, name in checkers:
    lit = (end + 2 + 3) & ~3
    assert word(lit) + entry + 0x20 == fmt and word(lit + 4) + entry + 0x22 == name
    assert tag in cstr(fmt) and cstr(name).startswith("CheckSet")
    code = [(entry, end), (getter, getter + 6)]
    reads = [(lit, lit + 8), (getter + 8, getter + 12), (ctx + off, ctx + off + 4),
             (req + 8, req + 9)]
    runs = logs = 0
    for marker in (0, 1, 2, 0xff, 0x101):
        for cur in (0, 1, 2, 0xff, 0x100, 0xffffffff):
            for rq in (0, 1, 2, 0x7f, 0x80, 0xff):
                vm, seen = machine(code, reads, (off, cur))
                vm.mem_write(req, bytes(range(0x30, 0x40)))
                vm.mem_write(req + 8, bytes((rq, 0xee, 0xdd, 0xcc)))
                enter(vm, req, marker)
                pc = go(vm, entry, (sentinel, logger))
                runs += 1
                assert callee_saved_ok(vm)
                if marker != 1:
                    assert pc == sentinel and vm.reg_read(UC_ARM_REG_R0) == ctx
                    assert (req + 8, 1) not in seen and (ctx + off, 4) not in seen
                elif cur == rq:
                    assert pc == sentinel and vm.reg_read(UC_ARM_REG_R0) == ctx
                else:
                    assert pc == logger and vm.reg_read(UC_ARM_REG_LR) == sentinel | 1
                    got = tuple(vm.reg_read(r) for r in
                                (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
                    assert got == (fmt, name, cur, rq), got
                    logs += 1
    print("%s: %d runs, %d tail-branches to 0x%08x with (fmt,name,u32 cur,u8 req)"
          % (tag, runs, logs, logger))
PYTHON
```

## Receipts

The script was run twice in the same environment with the same image, using the Python above saved to a scratch file. Both runs exited 0, and both stdouts have SHA-256 `e12bb5a2772b295cc4bfda712f6d6187c568afb39d673be673625ecdc99ee837`:

```text
GetRelKeyGroup: 26 cases; 0,2,3,4 -> 0; 1,5 -> 1; 14 out-of-range -> logger(fmt,type) then 1
DetectPowerOffFactor: 180 runs, 32 tail-branches to 0x6393ff0c with (fmt,name,u32 cur,u8 req)
FallDetectionMode: 180 runs, 32 tail-branches to 0x6393ff0c with (fmt,name,u32 cur,u8 req)
```

A third run fed the script, extracted from this record, through the heredoc form shown above. Its stdout had the same SHA-256.

## Assumptions

- AAPCS: the faked logger return for GetRelKeyGroup assumes that 0x6393ff0c returns to LR and preserves r4-r11 and SP. Its body is not replayed here.
- The marker-1 checker runs use private state. They show the checker's behaviour when a caller passes r1 = 1, which the packaged rows do not do through the dispatchers 0x63be0cd4 and 0x63be0c88.
- All private bases are word-aligned. The code under test uses no LDM/STM or LDRD/STRD on private data except the PUSH/POP on the aligned stack.

## Not established

- What the REL_KEY_TYPE values 0..5 denote and what the returned groups 0 and 1 mean.
- What the callers 0x638a3878 and 0x63d1f472 do with the result.
- What writes the context words at 0x644084b0 and 0x644084b4, and whether they hold only byte-range values at runtime.
- What setting ids 0x4097 and 0x40b4 control on the camera, and what the rows' second words 0x63be1521 and 0x63bdca3d do.
- Whether any runtime path passes marker 1 to these checkers.
- The body of the logger 0x6393ff0c.
