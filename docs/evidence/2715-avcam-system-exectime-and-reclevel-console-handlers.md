# E2715 - SYSTEM exec-time and RecLevel console handlers

- **Date:** 2026-11-29

Two console-command tags in the ILCE-6400 2.00 ORIL image at 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. `SYSTEM` (shard S1A) was located by [E1830](1830-avcam-1a-f0000000-not-mmio-and-sys-console.md) section 3.5, and `RecLevel` (shard S2A) by [E1913](1913-avcam-2a-2b-tags-and-dfe-mmio.md). The S2A `RecLevel` note on main cited E1841; that citation is stale, since E1841 on main is the STOP frame-report record and does not mention this tag. The new note cites E1913. Thumb decoding used capstone through `tools.research.bl_disasm`; call counts come from the Phase 0 SQLite `call_edge` table. The replay below uses Unicorn 2.1.4 under Python 3.14.5.

The replay maps only explicit original code windows, the original data words each run reads, a private stack prefilled with 0xcc, and private constructed object state. Every fetch outside a code window fails the run, as does every read or write outside the declared ranges. The stub logger 0x63c154f4 (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`) is executed as original code, so no logger return is synthesized. Non-logger callees outside the tags are intercepted at their entry and either stop the run or receive a faked AAPCS return (r0 set, PC set to LR); each faked return is labeled below. All word, halfword and STM accesses in the replayed paths are naturally aligned; on the 16-byte path of the ARM routine 0x63ab877c, SUBS at 0x63ab8804 gives -0x10 so the STMGE at 0x63ab8808..0x63ab8814 do not execute, ADDS at 0x63ab8820 gives 0, and the two STMGE at 0x63ab8824/0x63ab8828 store with base 0x6419059c, word-aligned as ARMv7 requires.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| SYSTEM | `getime`/`cetime` handlers: four (u32, u16) logger reads of object fields +0x14..+0x30, clearing of +0x14..+0x33, return 0; every handler instruction run as original code with nothing faked (3 cases); the getter's first-call path as labelled supporting evidence with one faked return (2 cases) | 5 | SPEC_READY |
| RecLevel | `srl` handler: signed argc test, low byte of the conversion result, 8-byte message {u32 0x118, u8 level} passed to entry +0x24 of the object's word-0 table, return 0; conversion and table callee faked | 11 | DECOMPILED |

Grading rule (the same words in E2711, E2712, E2713, E2715 and E2716): a tag is SPEC_READY only when every instruction of its own code runs as original code in a case with no synthesized callee return and no constructed callee result ([E0776](0776-avcam-display-sample-and-raw-geometry.md): "No logger return or external callback is synthesized"). A run may stop at the entry of a logger or of another callee whose body is outside the tag. Code after such a call counts only when it is shared code that a case without any synthesized return also executes (the E0776 FOPD continuation). Code reached only after a faked return keeps the tag DECOMPILED (E0776 DepthMap; [E1968](1968-avcam-restart-release-idt-setaf-sync-tags.md) idt_SetAF_sync). Constructed state is allowed, for example a set singleton guard word or the logger suppression byte at singleton+0x1908 that E0776 uses for SFD_IN_A_SAMPLE. Faked-return cases are kept only as labelled supporting evidence.

SYSTEM is SPEC_READY under this rule. Both handlers are branch-free, and in the three guard-set runs every handler instruction runs as original code, together with the getter's guard-set path, the four field helpers and the stub logger; no callee return is synthesized and 0x63ab6450 is never reached. The one faked return, of 0x63ab6450, lies inside the first-call path of the callee 0x63614734, which is not code of the tag; that path rejoins the guard-set path at 0x63614762, and E0776 keeps "first singleton construction" as a separate dependency. The two first-call runs are labelled supporting evidence. RecLevel is DECOMPILED: every completed path gives the table callee 0x63d65016 (BLX 0x639ecd6e) a faked return, and the code after it (MOVS r0,#0 at 0x639ecd70, ADD SP/POP at 0x639ecd72/0x639ecd74) is unique to the handler and reached only after that return; the argc > 1 path also fakes 0x63abb06c. [E1904](1904-avcam-setting-dispatch-boundaries.md) applies the same standard to setting dispatchers. An original replay of 0x63d65016 and 0x63abb06c through their returns would raise RecLevel.

## SYSTEM

Both entries are the last two command rows of the "adf" console table 0x6450cf0c..0x6450daf3. The table start is built by LDR/ADD at 0x6360dfd2/0x6360dfd6 and passed as r1, with r0 = "adf" (0x63e91edb, LDR/ADD at 0x6360dfd0/0x6360dfd4), to BL 0x63633a90 at 0x6360dfd8 in function 0x6360dfc4. The table is a sequence of three-word rows: 105 command rows {short name, long name, handler|1} interleaved with 149 help rows {0x63ed8aa6 (an empty string), text, 0}, followed by a zero row at 0x6450daf4. 0x6450d5fc, the address E1830 cites, is the `gmem` command row that E1830 lists first; the whole-image scan below finds no reference to it. Entry 0x6450dadc is {0x63e93aab `getime`, 0x63e93ab2 `[SYSTEM]GetExecTime`, 0x6360b051}; entry 0x6450dae8 is {0x63e93ac6 `cetime`, 0x63e93acd `[SYSTEM]ClearExecTime`, 0x6360b02d}. The replay asserts all six words. A whole-image scan (BL, BLX, B.W, B<cond>.W and 16-bit branch encodings at every halfword; aligned data words equal to the address or address|1; 16-bit ADD Rd,PC preceded within 32 halfwords by a PC-relative literal load into Rd; MOVW/MOVT pairs) finds the handlers referenced only by the data words 0x6450daf0 (0x6360b02d) and 0x6450dae4 (0x6360b051), and the table start 0x6450cf0c only by the pair at 0x6360dfd2/0x6360dfd6. E1830 found no `string_ref` rows for the two `[SYSTEM]` strings; they are the long names of these two entries. The handlers print `[ADF][DBGCMD]` formats, so the `DBGCMD` tag (S2A, 89 strings) shares these two handlers and is not changed here.

`cetime`, Thumb 0x6360b02c (the LDR precedes the push; Phase 0 indexes the function at 0x6360b02e). LDR 0x6360b02c (pool 0x6360b04c = 0x008859dc) and ADD r0,pc 0x6360b030 give 0x63e90a10 `[ADF][DBGCMD]System ClearExecTime`; BL 0x6360b032 to the logger. BL 0x6360b036 calls the getter 0x63614734, and BL 0x6360b03a calls 0x63c0eef6, which stores zero words at +0x14, +0x18, +0x1c and +0x20 of the returned object. BL 0x6360b03e calls the getter again and BL 0x6360b042 calls 0x63c0ef0a, which zeroes +0x24, +0x28, +0x2c and +0x30. MOVS r0,#0 at 0x6360b046, POP at 0x6360b048. The handler has no branch.

`getime`, Thumb 0x6360b050. Eight zero stores at 0x6360b056..0x6360b064 clear a 32-byte stack frame. BL 0x6360b066 (getter) and BL 0x6360b06e call 0x63c0eed2 with r1 = sp+0x18 and r2 = sp+8; it copies u32 +0x14 and u16 +0x18 to r1, u32 +0x1c and u16 +0x20 to r2. BL 0x6360b072 (getter) and BL 0x6360b07a call 0x63c0eee4 with r1 = sp+0x10 and r2 = sp, copying +0x24/+0x28 and +0x2c/+0x30 the same way. Four logger calls at 0x6360b088, 0x6360b096, 0x6360b0a4 and 0x6360b0b2 pass (format, u32, LDRH u16) with formats 0x63e90a32, 0x63e90a64, 0x63e90a97 and 0x63e90ac9: `[ADF][DBGCMD]CPU2 ExecTime 60Hz max m/s 0x%x 0x%x`, `... 60Hz over ...`, `... 48Hz max ...`, `... 48Hz over ...`. MOV r0,r4 (zero) at 0x6360b0b6, POP at 0x6360b0ba. No branch.

Getter 0x63614734. LDR 0x63614736 / ADD 0x6361473a give the word 0x641905d0; TST bit 0 at 0x63614740 and BNE 0x63614744 skip to 0x63614762, which returns 0x64190598 (LDR 0x63614762 / ADD 0x63614764). With bit 0 clear, BL 0x6361474c calls 0x636146e8 with r0 = 0x64190598, the STR at 0x63614752 writes 1 to 0x641905d0, and BL 0x6361475e calls 0x63ab27c4 with r0 = 0x64190598, r1 = word 0x645abfb0 (0x636146d1) and r2 = word 0x645a69ec (0x6455e7a0). 0x63ab27c4 swaps r0 and r1 and branches (B.W 0x63ab27d2) to 0x63ab6450. That callee is not replayed: in the two first-call runs (labelled supporting evidence) it receives a faked return of 0 after the replay records (0x636146d1, 0x64190598, 0x6455e7a0); its body calls 0x63abb644 with r0 = 0x6455e558 and, when r2 is nonzero, 0x635dd340 with r0 = 0x10. Execution then continues at the shared return block 0x63614762. 0x636146e8 stores the word at 0x645a287c (0x644e5c38) + 8 = 0x644e5c40 at +0 (STR post-indexed at 0x636146fa), calls the ARM code at 0x63ab877c (BLX 0x636146fe) with (+4, 0, 0x10), which the replay executes and which zeroes +0x04..+0x13, stores zero at +0x14..+0x30 (0x63614708..0x63614724) and 0xf at +0x34 (0x63614728).

Phase 0 call edges: 0x63614734 has 7 call sites in 4 functions (0x6360b02e, 0x6360b050, 0x63614644, 0x63c0ed64). 0x63c0eed2, 0x63c0eee4, 0x63c0eef6 and 0x63c0ef0a each have exactly one call-edge row, from the two handlers above; no other caller was found in the Phase 0 `call_edge` table (indirect references were not scanned). The two other callers of the getter are where the fields might be written; they are not analyzed here.

Cases: `getime` on a constructed object with patterned fields and the bit-0 word set, with argc/argv (0,0) and (3, argv); `cetime` on the same object; `getime` and `cetime` with the bit-0 word clear (first-call path, supporting evidence). Each run ends at the LR sentinel with r0 = 0 and SP restored (asserted in all five). The snippet asserts that the three guard-set runs execute all 10 `cetime` and 42 `getime` instructions, the 11 instructions of the getter's guard-set path and return block, the 34 instructions of the four field helpers and the 4 of the stub logger, with no call to 0x63ab6450. In the first-call runs 0x63ab6450 is offered exactly once, since the second getter call in each handler sees bit 0 set, and all logged values are zero.

## RecLevel

Entry 0x645558a0 is {0x63f5675c `srl`, 0x63f56760 `[RecLevel]SetRecLevel [volume]`, 0x639ecd3d} (asserted by the replay), the first three-word command row of the "audioip" debug command table at 0x645558a0 (27 command rows, as the S2A note on main records; the table start is built by LDR r1 at 0x639ecfda and ADD r1,pc at 0x639ecfde and passed with r0 = "audioip" to BL 0x63633a90 at 0x639ecfe0 in function 0x639ecfcc). The whole-image scan described under SYSTEM finds the handler referenced only by the data word 0x645558a8. Domain note: the word before this table, 0x6455589c, points to the string `15AudioIpCmdQueue` at 0x63f57bd0, which suggests (inference only) an audio-input command; the tag stays in S2A. The S9R tag `volume` indexes the same string and is not changed here.

Handler, Thumb 0x639ecd3c, 0x5c-byte frame after `push {r4,r5,lr}`. MOV r4,r0 at 0x639ecd3e keeps argc and MOV r5,r1 at 0x639ecd44 keeps argv. LDR 0x639ecd40 (pool 0x639ecd78 = 0x005698bf) and ADD r0,pc 0x639ecd46 give 0x63f56609 `RecLevel SetRecLevel\n`; BL 0x639ecd48 calls the logger (r1 still argv, r2 unchanged). MOV.W r3,#0x118 at 0x639ecd4e and STR at 0x639ecd52 write 0x118 to sp+4. CMP r4,#1 at 0x639ecd4c with BLE 0x639ecd5e at 0x639ecd54 is a signed test: argc <= 1 (including negative values) takes MOVS r0,#0 at 0x639ecd5e. Otherwise LDR r0,[r5,#4] at 0x639ecd56 loads argv[1], BL 0x639ecd58 calls 0x63ab662c, and B at 0x639ecd5c skips the MOVS. 0x63ab662c sets r1 = 0 (0x63ab662e) and r2 = 10 (0x63ab6632) and branches (B.W 0x63ab6638) to 0x63abb06c. STRB.W at 0x639ecd60 stores the low byte of r0 at sp+8. BL 0x639ecd64 calls 0x63d63d46, a B.W to 0x639eb368. LDR r3,[r0] at 0x639ecd6a, LDR r3,[r3,#0x24] at 0x639ecd6c and BLX r3 at 0x639ecd6e call through the object's word-0 table with r0 = object and r1 = sp+4 (ADD at 0x639ecd68). MOVS r0,#0 at 0x639ecd70, POP at 0x639ecd74; the callee's return value is discarded.

Getter 0x639eb368 has the same shape as 0x63614734: bit 0 of 0x6438ae2c selects between returning 0x6438ae34 and calling 0x639eb028 first. The replay runs the bit-set path. With bit 0 clear the run stops at 0x639eb028 with r0 = 0x6438ae34; that callee is not replayed (it calls 0x639eb010, 0x639ec760 and further callees). In the body of 0x639eb028 (0x639eb028..0x639eb0d2) the only store to word 0 is the post-indexed STR at 0x639eb03c of the word at 0x645a9c68 (0x644ff260) + 8 = 0x644ff268 (found by listing that range for stores with base r4 or r0 at offset 0); its callees were not checked. The replay therefore uses word 0 = 0x644ff268 as private constructed state, whose entry +0x24 is the original word 0x63d65017. Phase 0: 0x639eb368 has 3 call sites in 2 functions, 0x63d63d46 has 14 callers, 0x63ab662c has 596 call sites.

Two non-logger callees are faked: 0x63abb06c (entered with argv[1], 0, 10) returns the case value, and 0x63d65016 returns 0 or 0x12345678. Cases: argc 0x80000000, 0 and 1 (no conversion call, level 0); argc 2 with conversion results 0, 7, 0xff, 0x100, 0x1ff and 0xffffffff (levels 0, 7, 0xff, 0, 0xff, 0xff); argc 3 with 42; and the bit-clear stop. In every completed case the table callee receives r0 = 0x6438ae34 and r1 = sp+4 pointing at `18 01 00 00 <level>`; bytes sp+9..sp+0xb keep the 0xcc fill, so the handler does not write them. The handler returns 0 regardless of the callee's return value.

## Standalone verification

From the checkout root, supply the locally extracted image and a Python environment with Unicorn 2.1.4. The script runs all 16 cases and loads only the image path given as its argument.

```sh
python -I - path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, ARGS = 0x635c6000, 0x10000000, 0x10001000, 0x10002000
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
LOG = 0x63c154f4
EXECUTED = set()


def word(a):
    return unpack("<I", data[a - BASE:a - BASE + 4])[0]


def walk(start, end):
    """Thumb instruction addresses in [start, end), by the first-halfword length rule."""
    out, pc = set(), start
    while pc < end:
        out.add(pc)
        pc += 4 if (word(pc) & 0xffff) >> 11 in (0x1d, 0x1e, 0x1f) else 2
    assert pc == end
    return out


def run(entry, args, code, rw, ro, fakes, state=(), argmem=b""):
    """code: executable (start, end) windows; rw/ro: data (start, end) ranges;
    fakes: {address: return value, or None to stop there}."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {a & ~0xfff for s, e in code for a in (s, e - 1)}
    pages |= {a & ~0xfff for a in fakes}
    pages |= {a & ~0xfff for s, e in list(rw) + list(ro) for a in (s, e - 1)}
    for p in sorted(pages):
        vm.mem_map(p, 4096, u.UC_PROT_ALL)
        vm.mem_write(p, data[p - BASE:p - BASE + 4096])
    vm.mem_map(STACK, 4096)
    vm.mem_write(STACK, b"\xcc" * 4096)
    vm.mem_map(ARGS, 4096, u.UC_PROT_READ)
    vm.mem_write(ARGS, argmem)
    for addr, blob in state:
        vm.mem_write(addr, blob)
    for reg, val in zip(REGS, args):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    calls, stops = [], []

    def inside(a, n, ranges):
        return any(s <= a and a + n <= e for s, e in ranges)

    def on_code(m, pc, n, _):
        regs = tuple(vm.reg_read(r) for r in REGS)
        if pc in fakes:
            msg = bytes(vm.mem_read(regs[1], 8)) if STACK <= regs[1] < STACK + 4096 else b""
            calls.append((pc, regs, msg))
            if fakes[pc] is None:
                stops.append(pc)
                vm.emu_stop()
                return
            vm.reg_write(UC_ARM_REG_R0, fakes[pc])  # FAKED AAPCS return
            vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            return
        assert inside(pc, n, code), hex(pc)
        EXECUTED.add(pc)
        if pc == LOG:
            calls.append((pc, regs[:3], b""))

    def on_read(m, k, a, n, v, _):
        assert inside(a, n, code) or inside(a, n, rw) or inside(a, n, ro) or \
            STACK <= a < STACK + 4096 or ARGS <= a < ARGS + 4096, (hex(a), n)

    def on_write(m, k, a, n, v, _):
        assert inside(a, n, rw) or STACK <= a < STACK + 4096, (hex(a), n)

    def on_bad(m, k, a, n, v, _):
        assert k == u.UC_MEM_FETCH_UNMAPPED and a == SENT, hex(a)
        stops.append(SENT)
        return False

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, on_bad)
    try:
        vm.emu_start(entry | 1, 0, count=800)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(stops) == 1, stops
    out = dict(r0=vm.reg_read(UC_ARM_REG_R0), sp=vm.reg_read(UC_ARM_REG_SP))
    return stops[0], out, calls, lambda a, n: bytes(vm.mem_read(a, n))


# ---- [SYSTEM] getime / cetime console handlers -------------------------
for entry, short, long_, handler in ((0x6450dadc, 0x63e93aab, 0x63e93ab2, 0x6360b051),
                                     (0x6450dae8, 0x63e93ac6, 0x63e93acd, 0x6360b02d)):
    assert (word(entry), word(entry + 4), word(entry + 8)) == (short, long_, handler)
GET, CET = 0x6360b050, 0x6360b02c
OBJ, GUARD, VT = 0x64190598, 0x641905d0, 0x644e5c40
REG_CB, DTOR, DSO = 0x63ab6450, 0x636146d1, 0x6455e7a0
SYS_CODE = [(0x6360b02c, 0x6360b0cc), (0x63614734, 0x63614780), (0x636146e8, 0x63614734),
            (0x63c0eed2, 0x63c0ef1e), (LOG, LOG + 8), (0x63ab877c, 0x63ab8894),
            (0x63ab27c4, 0x63ab27d6)]
SYS_RW = [(OBJ, GUARD + 4)]
SYS_RO = [(0x645a287c, 0x645a2880), (0x645abfb0, 0x645abfb4), (0x645a69ec, 0x645a69f0)]
FMT = (0x63e90a32, 0x63e90a64, 0x63e90a97, 0x63e90ac9)
CLR = 0x63e90a10
print("SYSTEM table entries: getime->0x6360b050 cetime->0x6360b02c")

pattern = bytes(range(0x40, 0x40 + 0x38))
EXECUTED.clear()
built = [(OBJ, pattern), (GUARD, pack("<I", 1))]
f = unpack("<14I", pattern)
for args in ((0, 0), (3, ARGS)):
    stop, out, calls, mem = run(GET, args, SYS_CODE, SYS_RW, SYS_RO, {REG_CB: None}, built)
    want = [(LOG, (FMT[i], f[5 + 2 * i], f[6 + 2 * i] & 0xffff), b"") for i in range(4)]
    assert stop == SENT and out["r0"] == 0 and calls == want and mem(OBJ, 0x3c) == pattern + pack("<I", 1)
    assert out["sp"] == STACK + 0x800
print("GET constructed: four logger calls (fmt, u32 +0x14/+0x1c/+0x24/+0x2c, u16 +0x18/+0x20/+0x28/+0x30), r0=0, object unchanged")

stop, out, calls, mem = run(CET, (0, 0), SYS_CODE, SYS_RW, SYS_RO, {REG_CB: None}, built)
assert stop == SENT and out["r0"] == 0 and calls == [(LOG, (CLR, 0, 0), b"")]
assert out["sp"] == STACK + 0x800
assert mem(OBJ, 0x3c) == pattern[:0x14] + bytes(0x20) + pattern[0x34:] + pack("<I", 1)
print("CET constructed: logger(0x63e90a10), +0x14..+0x33 zeroed, +0x00..+0x13 and +0x34 kept, r0=0")
# guard-set runs: no callee return is synthesized (0x63ab6450 is a stop and is never reached)
for name, lo, hi in (("cetime", 0x6360b02c, 0x6360b04a), ("getime", 0x6360b050, 0x6360b0bc),
                     ("getter set path", 0x63614734, 0x63614746), ("getter return", 0x63614762, 0x63614768),
                     ("0x63c0eed2", 0x63c0eed2, 0x63c0eee4), ("0x63c0eee4", 0x63c0eee4, 0x63c0eef6),
                     ("0x63c0eef6", 0x63c0eef6, 0x63c0ef0a), ("0x63c0ef0a", 0x63c0ef0a, 0x63c0ef1e),
                     ("logger stub", LOG, LOG + 8)):
    body = walk(lo, hi)
    assert body <= EXECUTED, (name, sorted(hex(a) for a in body - EXECUTED))
    print(f"  guard-set coverage {name} {lo:#x}..{hi:#x}: {len(body)}/{len(body)} instructions, nothing faked")

fresh = [(OBJ, b"\xcc" * 0x38), (GUARD, pack("<I", 0))]
for entry, logs in ((GET, [(LOG, (x, 0, 0), b"") for x in FMT]), (CET, [(LOG, (CLR, 0, 0), b"")])):
    stop, out, calls, mem = run(entry, (0, 0), SYS_CODE, SYS_RW, SYS_RO, {REG_CB: 0}, fresh)
    seq = [c for c in calls if c[0] == REG_CB]
    assert stop == SENT and out["r0"] == 0 and len(seq) == 1 and seq[0][1][:3] == (DTOR, OBJ, DSO)
    assert [c for c in calls if c[0] == LOG] == logs
    assert mem(OBJ, 0x3c) == pack("<I", VT) + bytes(0x30) + pack("<I", 0xf) + pack("<I", 1)
    assert out["sp"] == STACK + 0x800
print("GET/CET first call: callee 0x636146e8 sets word 0 = 0x644e5c40, zeros +0x04..+0x33, +0x34=0xf, guard=1;")
print("  0x63ab6450 offered (0x636146d1, 0x64190598, 0x6455e7a0) once [faked return 0]; logger values all zero; r0=0")

# ---- [RecLevel] srl console handler ---------------------------------------
assert (word(0x645558a0), word(0x645558a4), word(0x645558a8)) == (0x63f5675c, 0x63f56760, 0x639ecd3d)
SRL, RL_OBJ, RL_GUARD, RL_TBL, SLOT = 0x639ecd3c, 0x6438ae34, 0x6438ae2c, 0x644ff268, 0x63d65016
CONV, CTOR = 0x63abb06c, 0x639eb028
assert word(RL_TBL + 0x24) == SLOT | 1
RL_CODE = [(0x639ecd3c, 0x639ecd7c), (LOG, LOG + 8), (0x63ab662c, 0x63ab663c),
           (0x63d63d46, 0x63d63d4a), (0x639eb368, 0x639eb3b4)]
RL_RO = [(RL_GUARD, RL_GUARD + 4), (RL_OBJ, RL_OBJ + 4), (RL_TBL + 0x24, RL_TBL + 0x28)]
built = [(RL_GUARD, pack("<I", 1)), (RL_OBJ, pack("<I", RL_TBL))]
argmem = pack("<4I", ARGS + 0x40, ARGS + 0x48, ARGS + 0x50, 0) + bytes(0x30) + b"srl\0\0\0\0\0" + b"12\0\0\0\0\0\0" + b"x\0"
print("RecLevel table entry 0x645558a0: srl -> 0x639ecd3c; word-0 table 0x644ff268, entry +0x24 = 0x63d65017")
cases = [(0x80000000, None, 0, 0), (0, None, 0, 0), (1, None, 0, 0), (2, 0, 0, 0), (2, 7, 0, 7), (2, 0xff, 0x12345678, 0xff),
         (2, 0x100, 0, 0), (2, 0x1ff, 0, 0xff), (2, 0xffffffff, 0, 0xff), (3, 42, 0, 42)]
for argc, conv, slot_ret, level in cases:
    fakes = {SLOT: slot_ret, CTOR: None}
    if conv is not None:
        fakes[CONV] = conv
    stop, out, calls, mem = run(SRL, (argc, ARGS), RL_CODE, [], RL_RO, fakes, built, argmem)
    msg = pack("<IB", 0x118, level) + b"\xcc\xcc\xcc"
    want = [(LOG, (0x63f56609, ARGS, 0), b"")]
    if conv is not None:
        want.append((CONV, (ARGS + 0x48, 0, 10, calls[1][1][3]), calls[1][2]))
    msg_ptr = STACK + 0x800 - 12 - 0x5c + 4
    want.append((SLOT, (RL_OBJ, msg_ptr, calls[-1][1][2], calls[-1][1][3]), msg))
    assert stop == SENT and out["r0"] == 0 and out["sp"] == STACK + 0x800 and calls == want, (argc, conv, calls)
    print(f"srl argc={argc:#x} conv={'-' if conv is None else hex(conv)} slot_ret={slot_ret:#x}: msg {msg[:5].hex()} r0=0")
stop, out, calls, mem = run(SRL, (1, ARGS), RL_CODE, [], RL_RO, {SLOT: 0, CTOR: None},
                            [(RL_GUARD, pack("<I", 0))], argmem)
assert stop == CTOR and calls[-1][1][0] == RL_OBJ
print("srl with guard word 0: stops at callee 0x639eb028 with r0=0x6438ae34 (not replayed)")
PYTHON
```

## Receipts

Two runs with the image at its local extraction path gave identical stdout of 26 lines, SHA-256 `d3288d785c5ce6aa83f226b6ca74436bd4c609eadb8873f0b5620d8de34128c9`, exit status 0 both times. The script text between the heredoc markers has SHA-256 `ed5bbfd66c515ef0796dde22d9eb927604103c6cd23174caf0ddbde94ddab42e`.

```text
SYSTEM table entries: getime->0x6360b050 cetime->0x6360b02c
GET constructed: four logger calls (fmt, u32 +0x14/+0x1c/+0x24/+0x2c, u16 +0x18/+0x20/+0x28/+0x30), r0=0, object unchanged
CET constructed: logger(0x63e90a10), +0x14..+0x33 zeroed, +0x00..+0x13 and +0x34 kept, r0=0
  guard-set coverage cetime 0x6360b02c..0x6360b04a: 10/10 instructions, nothing faked
  guard-set coverage getime 0x6360b050..0x6360b0bc: 42/42 instructions, nothing faked
  guard-set coverage getter set path 0x63614734..0x63614746: 8/8 instructions, nothing faked
  guard-set coverage getter return 0x63614762..0x63614768: 3/3 instructions, nothing faked
  guard-set coverage 0x63c0eed2 0x63c0eed2..0x63c0eee4: 9/9 instructions, nothing faked
  guard-set coverage 0x63c0eee4 0x63c0eee4..0x63c0eef6: 9/9 instructions, nothing faked
  guard-set coverage 0x63c0eef6 0x63c0eef6..0x63c0ef0a: 8/8 instructions, nothing faked
  guard-set coverage 0x63c0ef0a 0x63c0ef0a..0x63c0ef1e: 8/8 instructions, nothing faked
  guard-set coverage logger stub 0x63c154f4..0x63c154fc: 4/4 instructions, nothing faked
GET/CET first call: callee 0x636146e8 sets word 0 = 0x644e5c40, zeros +0x04..+0x33, +0x34=0xf, guard=1;
  0x63ab6450 offered (0x636146d1, 0x64190598, 0x6455e7a0) once [faked return 0]; logger values all zero; r0=0
RecLevel table entry 0x645558a0: srl -> 0x639ecd3c; word-0 table 0x644ff268, entry +0x24 = 0x63d65017
srl argc=0x80000000 conv=- slot_ret=0x0: msg 1801000000 r0=0
srl argc=0x0 conv=- slot_ret=0x0: msg 1801000000 r0=0
srl argc=0x1 conv=- slot_ret=0x0: msg 1801000000 r0=0
srl argc=0x2 conv=0x0 slot_ret=0x0: msg 1801000000 r0=0
srl argc=0x2 conv=0x7 slot_ret=0x0: msg 1801000007 r0=0
srl argc=0x2 conv=0xff slot_ret=0x12345678: msg 18010000ff r0=0
srl argc=0x2 conv=0x100 slot_ret=0x0: msg 1801000000 r0=0
srl argc=0x2 conv=0x1ff slot_ret=0x0: msg 18010000ff r0=0
srl argc=0x2 conv=0xffffffff slot_ret=0x0: msg 18010000ff r0=0
srl argc=0x3 conv=0x2a slot_ret=0x0: msg 180100002a r0=0
srl with guard word 0: stops at callee 0x639eb028 with r0=0x6438ae34 (not replayed)
```

## Assumptions

- The private constructed state (bit 0 set at 0x641905d0 or 0x6438ae2c, patterned fields at 0x64190598, word 0 = 0x644ff268 at 0x6438ae34) stands in for runtime state; the replay does not show which runs first in the camera.
- The faked returns of 0x63ab6450 (supporting evidence only), 0x63abb06c and 0x63d65016 follow AAPCS (r0 return, LR resume); their internals are not modelled.
- Stack contents outside the bytes each handler writes are a 0xcc fill chosen by the replay.

## Not established

- What 0x63abb06c computes from argv[1] (string-to-number is inferred only from the (argv[1], 0, 10) arguments), what 0x63d65016 does with message 0x118, and the meaning of 0x118.
- The body of 0x63ab6450 and of 0x639eb028, and whether any callee of 0x639eb028 changes word 0 of 0x6438ae34.
- Which code writes the exec-time fields +0x14..+0x30 (the getter's other callers 0x63614644 and 0x63c0ed64 were not analyzed), the units behind "m/s", and whether `getime`/`cetime` can be the first caller of 0x63614734 in a running camera.
- The console dispatcher that calls these handlers, and the relation of `srl` to the `[ADF][DBGCMD]Input SetRecLevel` handler 0x6360d264.
- Camera behavior; this is a bounded CPU-only replay.
