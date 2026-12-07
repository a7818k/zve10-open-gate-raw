# E2716 - ENCHANDLER stop dump and SENSER service-result branches

- **Date:** 2026-11-29

Two tags whose own code is small enough to replay instruction by instruction. Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Static decoding used capstone in Thumb mode, starting at each function entry (a BL target or an indexed function start). The Phase 0 SQLite index served as a lead for strings, functions and call edges. Replay used Unicorn 2.1.4 on original code pages, explicit original data words and private constructed state.

Grading rule (the same words in E2711, E2712, E2713, E2715 and E2716): a tag is SPEC_READY only when every instruction of its own code runs as original code in a case with no synthesized callee return and no constructed callee result ([E0776](0776-avcam-display-sample-and-raw-geometry.md): "No logger return or external callback is synthesized"). A run may stop at the entry of a logger or of another callee whose body is outside the tag. Code after such a call counts only when it is shared code that a case without any synthesized return also executes (the E0776 FOPD continuation). Code reached only after a faked return keeps the tag DECOMPILED (E0776 DepthMap; [E1968](1968-avcam-restart-release-idt-setaf-sync-tags.md) idt_SetAF_sync). Constructed state is allowed, for example a set singleton guard word or the logger suppression byte at singleton+0x1908 that E0776 uses for SFD_IN_A_SAMPLE. Faked-return cases are kept only as labelled supporting evidence.

Locating records: `SENSER` was located by [E1825](1825-avcam-genlock-console-and-senser-packet.md) (section 3.3 names `0x639def98`). The `ENCHANDLER` LOCATED note cited E0715, a QEMU codec-model record that does not contain the string `ENCHANDLER` (grep); this record is the first one that gives its addresses.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| `ENCHANDLER` | Function `0x639b58fc`: four diagnostic calls with file, line, format and value operands, then a tail branch to `0x639d2fd0` with three zero-extended bytes | 4 | `SPEC_READY` |
| `SENSER` | Functions `0x639def54` and `0x639def98` with their wrappers `0x635dd490` and `0x635dd474`: entry banner, service-call operands, zero return versus error-format tail call | 16 | `DECOMPILED` |

## Reference scans

All six tag strings were searched over the whole 16,674,456-byte image by three methods: aligned 32-bit data words equal to the string address or the address|1; every 16-bit `ADD Rd, PC` preceded within 32 halfwords by a PC-relative literal load into the same Rd (16-bit `LDR`, reach 1,020 bytes, or `LDR.W`, reach 4,095 bytes) whose literal plus the ADD's PC gives the string; and `MOVW`/`MOVT` pairs on one register within 32 halfwords. Each string has exactly one site under these methods, confirmed by disassembly; no data word and no `MOVW`/`MOVT` pair refers to any of them.

| String | Text | Site (LDR / ADD) | Function |
| --- | --- | --- | --- |
| `0x63f3f80c` | `[ENCHANDLER]ImolaEncStop` | `0x639b591e` / `0x639b5922` | `0x639b58fc` |
| `0x63f3f825` | `[ENCHANDLER]m_ch_id       :0x%X` | `0x639b5944` / `0x639b594a` | `0x639b58fc` |
| `0x63f3f845` | `[ENCHANDLER]seq_id        :0x%X` | `0x639b596c` / `0x639b596e` | `0x639b58fc` |
| `0x63f3f865` | `[ENCHANDLER]stop_parameter:0x%X` | `0x639b5994` / `0x639b5996` | `0x639b58fc` |
| `0x63f4c174` | `[MC][SENSER][ERROR]: cannot regist callback` | `0x639def74` / `0x639def76` | `0x639def54` |
| `0x63f4c1b8` | `[MC][SENSER][ERROR]: cannot unregist callback` | `0x639defae` / `0x639defb0` | `0x639def98` |

Of these six strings the Phase 0 `string_ref` table resolves only `0x63f4c1b8`; the other five sites above are new. A scan of every halfword offset for Thumb `BL`, `BLX`, `B.W` and `B<cond>.W` encodings and 16-bit `B`, `B<cond>` and `CBZ`/`CBNZ` encodings, with the data-word, PIC-pair and `MOVW`/`MOVT` scans above applied to the entry addresses, finds one reference to each entry: `BL` at `0x639cdd1a` (indexed function `0x639cdcc4`) to `0x639b58fc`, `BL` at `0x63d4e588` (function `0x63d4e576`) to `0x639def54`, and `BL` at `0x63d4e5a0` (function `0x63d4e59a`) to `0x639def98`. No data word holds `0x639b58fd`, `0x639def55` or `0x639def99`. Callers through pointers computed in other ways were not searched.

## ENCHANDLER

Entry `0x639b58fc` (`PUSH {r4-r7, lr}`) keeps r0 in r6 and r1 in r7 and has no conditional branch. It runs four blocks. Each block calls `0x639d3d68` (`BL` at `0x639b5904`, `0x639b592e`, `0x639b5954`, `0x639b597c`) and passes that return as r0 to the diagnostic callee `0x63d5ad58` (`BL` at `0x639b592a`, `0x639b5950`, `0x639b5978`, `0x639b59a0`). The operands are r1 = `0x68`, r2 = 2, r3 = 0 in the first block (`MOVS` at `0x639b5926`) and 3 in the others (`MOV r3, r4`). The stack words are:

| Word | Value |
| --- | --- |
| `[sp]` | 3 |
| `[sp+4]` | sign-extended byte `r0+8` (`LDRSB.W` at `0x639b5908`, `0x639b5958`, `0x639b5980`; `SXTB` at `0x639b593a`) |
| `[sp+8]` | `0x63f3f7e4`, `common/imola_common_api_enc_handler.cpp` (`LDR`/`ADD` at `0x639b590c`/`0x639b591c`) |
| `[sp+0xc]` | line `0x2c5`, `0x2c6`, `0x2c7`, `0x2c8` |
| `[sp+0x10]` | the four formats in table order |
| `[sp+0x14]` | block 1: not written; block 2: zero-extended byte `r0+8` (`LDRB` at `0x639b5932`); block 3: byte `[r1]` (`LDRB` at `0x639b5972`); block 4: byte `[r1+1]` (`LDRB` at `0x639b599a`) |

After the fourth call, `LDRB` at `0x639b59a4`, `0x639b59a6` and `0x639b59a8` load r0 = byte `r0+8`, r1 = byte `[r1]` and r2 = byte `[r1+1]` (all zero-extended). `ADD SP` and `POP.W {r4-r7, lr}` at `0x639b59aa`/`0x639b59ac` restore the caller's registers, and `B.W 0x639d2fd0` at `0x639b59b0` tail-branches with the caller's LR. No ENCHANDLER string is referenced from `0x639d2fd0`.

`0x639d3d68` returns `0x6438569c` (`LDR`/`ADD` at `0x639d3d96`/`0x639d3d98`). When bit 0 of the word at `0x64386fac` is clear, it first calls `0x639d3ba4` with r0 = `0x6438569c`, stores 1 to `0x64386fac` and calls `0x63ab27c4`. The packaged word is 0. The replay sets it to 1 (constructed state) and runs the set-bit path. The clear-bit path is out of scope because it is the first-call singleton construction of a callee shared outside the tag (Phase 0 lists 4,293 call edges to `0x639d3d68`; E0776: "Logger transport and first singleton construction remain separate dependencies."), and it joins the set-bit path at `0x639d3d96`.

The diagnostic callee `0x63d5ad58` runs as original code. The replay sets the byte `0x64386fa4` (`0x6438569c` + `0x1908`) to 1 as constructed state, the logger suppression branch E0776 uses for SFD_IN_A_SAMPLE. `0x63d5ad58` copies its stack arguments into a new frame and calls `0x639d3e04` (`BL` at `0x63d5ad78`). That callee loads the byte (`LDRB.W` at `0x639d3e12`), takes `BNE 0x639d3f24` at `0x639d3e22` and returns through `ADD.W SP`/`POP.W` at `0x639d3f24`/`0x639d3f28`; `0x63d5ad58` then returns through `ADD SP`/`POP` at `0x63d5ad7c`/`0x63d5ad7e`. No callee return is synthesized in the ENCHANDLER cases.

The replay runs four byte patterns (`r0+8`, `[r1]`, `[r1+1]`) = (5,1,2), (0x80,0xff,0), (0xff,0x7f,0x80), (0,0,0xff). The harness records the logger arguments at `0x63d5ad58` and lets execution continue into it. All four runs give the operands above and stop at `0x639d2fd0` with the entry SP, LR equal to the caller's return address and r4-r7 unchanged. All 75 instructions `0x639b58fc..0x639b59b0` execute, as do the 18 instructions of `0x63d5ad58` and the 13 instructions of the suppressed path of `0x639d3e04`.

Grade: `SPEC_READY` under the rule above. Every instruction of the tag's function runs as original code, and the code after each logger call runs after an original logger return, with no synthesized callee return. The function ends in a tail branch, so nothing of the tag follows `0x639d2fd0`, whose body is outside the tag and not replayed.

## SENSER

`0x639def54` keeps r0 in r5. `BL 0x63d5acec` at `0x639def5e` passes r0 = `0x63f4c15e` (`[MC][SENS]: regist_cb`, a `SENS`-tagged string). `LDR` at `0x639def66` sets r0 = `0x68030c` (literal at `0x639def84`), r1 and r3 = r5, and `LDR` at `0x639def6a` sets r2 = the word at `0x645ab360` (packaged value `0x63d61ee3`). `BL 0x635dd490` follows at `0x639def6e`. `CBZ r0` at `0x639def72` sends zero to `POP {r4-r6, pc}` at `0x639def80`, which returns r0 = 0. A nonzero r0 gets r0 = `0x63f4c174` (`LDR`/`ADD` at `0x639def74`/`0x639def76`), then `POP.W {r4-r6, lr}` at `0x639def78` and a tail `B.W 0x63d5acec` at `0x639def7c`.

`0x639def98` keeps r0 in r4. `BL 0x63d5acec` at `0x639defa0` passes r0 = `0x63f4c1a0` (`[MC][SENS]: unregist_cb`, `SENS`-tagged). r0 = `0x68030c` and r1 = the word at `[r4]` (`LDR` at `0x639defa6`) go to `BL 0x635dd474` at `0x639defa8`. `CBZ r0` at `0x639defac` sends zero to `POP {r4, pc}` at `0x639defba`. A nonzero r0 gets r0 = `0x63f4c1b8` (`0x639defae`/`0x639defb0`), then `POP.W {r4, lr}` at `0x639defb2` and a tail `B.W 0x63d5acec` at `0x639defb6`.

The wrapper `0x635dd490` loads the word at `0x645a21e4 + 0x6914 = 0x645a8af8` (`LDR` at `0x635dd498`). It then loads `+0x14` (`0x635dd49a`) and `+0x1ec` (`LDR.W` at `0x635dd49c`), branches with `BLX r4` at `0x635dd4a0` and returns the callee's r0 through `POP {r3-r5, pc}`. `0x635dd474` does the same with slot `+0x1e8` (`LDR.W` at `0x635dd480`, `BLX r3` at `0x635dd484`, `POP {r3, pc}`). The packaged word at `0x645a8af8` is `0x635c6000`, the image base, so the file does not give the runtime target. The replay writes a private pointer chain at that word, with distinct private targets for the two slots. Both runs show the slot each wrapper uses.

Cases: each function with two inputs, and the service target answering 0, 1, `0x80000000` and `0xffffffff`; 16 runs. The `CBZ` tests zero against nonzero, so these values cover both outcomes. In all runs the service receives the operands above. Zero returns to the caller with r0 = 0 and the entry SP. Nonzero reaches the tail branch with the error format in r0, the entry SP and the caller's LR. r4-r7 are unchanged in both outcomes. All instructions of the four functions execute: 19 (`0x639def54..0x639def80`), 9 (`0x635dd490..0x635dd4a2`), 14 (`0x639def98..0x639defba`) and 9 (`0x635dd474..0x635dd486`).

Grade: `DECOMPILED` under the rule above. Every instruction is replayed, but not without synthesized returns, for two reasons. First, each `CBZ` outcome depends on the return of a runtime service whose pointer the file does not contain, and the replay supplies that return (a constructed callee result). [E1809](1809-avcam-panorama-callback-results.md) supplied callee returns in the same way and left its tags `LOCATED`. Second, the banner logger `0x63d5acec` gets a faked return at `BL 0x639def5e` and `BL 0x639defa0`, and the code after it (`0x639def62..0x639def80` and `0x639defa4..0x639defba`) is unique to each function (E0776 DepthMap). `0x63d5acec` has no early exit: it calls `0x63abea24` (`BL` at `0x63d5ad00`) and `0x639d3af8` (`BL` at `0x63d5ad0c`) unconditionally. Both blockers must go to raise the grade: an original replay of `0x63d5acec` through its return, and a replay of the resolved service target (or a repository rule that accepts a supplied service return).

Domain note: the code passes a code address (`0x63d61ee3`) and a caller value to a runtime service and reports failure with the Senser strings; it belongs with the Senser service-packet handler of E1825, not with image-sensor readout.

## Standalone verification

From the checkout root, supply the locally extracted image and a Python environment with Unicorn 2.1.4. The script maps only the listed original code pages, the original data words it names and private state. It stops when a write leaves the private stack or object page, when a read falls outside the allowed ranges, or when an instruction runs outside the listed code windows. The ENCHANDLER cases pass an empty `faked` set: the logger path is in the code windows and runs as original code. In the SENSER cases the banner logger `0x63d5acec` and the service targets are intercepted at their entry address before any of their instructions executes (labelled faked or supplied returns). Their pages are mapped only so that the code hook sees the arrival; none of their instructions lies inside the listed code windows, so any that executed would fail the code-window assertion. The private service targets hold `UDF` filler.

```sh
.venv/bin/python -I - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
    UC_ARM_REG_R12, UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, SENTINEL, OBJ = 0x10000000, 0x10001000, 0x10002000
SVC_TABLE, SVC_REG, SVC_UNREG = 0x10003000, 0x10004000, 0x10004100
ARGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
CALLEE_SAVED = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7)


def word(addr):
    return unpack("<I", data[addr - BASE:addr - BASE + 4])[0]


def walk(start, end):
    """Thumb instruction addresses in [start, end), by the first-halfword length rule."""
    out, pc = set(), start
    while pc < end:
        out.add(pc)
        pc += 4 if (word(pc) & 0xffff) >> 11 in (0x1d, 0x1e, 0x1f) else 2
    assert pc == end
    return out


EXECUTED = set()


def run(entry, regs, code, image_words, private, faked, stops, limit=400, watch=()):
    """Execute original Thumb code from `entry` with LR = SENTINEL.

    code: (start, end) windows of original instructions and literals allowed to execute/read.
    image_words: original data words allowed to be read (address list).
    private: {address: bytes} constructed state (stack is always private).
    faked: {pc: [r0, ...]} callees modelled as AAPCS returns (faked return): each arrival records
           the arguments, pops the next r0, overwrites the AAPCS scratch registers r1-r3/r12
           with junk, keeps r4-r11/SP, and sets PC <- LR.
           An arrival with an empty list is a stop.
    stops: addresses where execution is stopped and the arguments recorded.
    watch: original code addresses where the arguments are recorded and execution continues.
    """
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    pages = {s & ~0xfff for s, e in code} | {e & ~0xfff for s, e in code}
    pages |= {a & ~0xfff for a in image_words}
    pages |= {a & ~0xfff for a in private if BASE <= a < BASE + len(data)}
    # pages of faked callees and stops are mapped only so that the code hook sees the arrival;
    # the hook redirects or stops before any of their instructions executes
    pages |= {a & ~0xfff for a in list(faked) + list(stops) if BASE <= a < BASE + len(data)}
    for page in sorted(pages):
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    for page in (STACK, OBJ, SVC_TABLE, SVC_REG):
        vm.mem_map(page, 0x1000, u.UC_PROT_ALL)
        vm.mem_write(page, b"\xde\xde" * 0x800)  # UDF filler: never executed, never read
    overridden = set()
    for addr, blob in private.items():
        if (addr & ~0xfff) in pages:
            vm.mem_protect(addr & ~0xfff, 0x1000, u.UC_PROT_ALL)
            overridden |= set(range(addr, addr + len(blob)))
        vm.mem_write(addr, blob)
    sp0 = STACK + 0x800
    vm.reg_write(UC_ARM_REG_SP, sp0)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    for reg in CALLEE_SAVED:
        vm.reg_write(reg, 0xC5C50000 | reg)
    for reg, val in zip(ARGS, regs):
        vm.reg_write(reg, val)
    calls, result = [], {}
    readable = {a + k for a in image_words for k in range(4)} | overridden

    def snap(pc):
        sp = vm.reg_read(UC_ARM_REG_SP)
        return (pc, tuple(vm.reg_read(r) for r in ARGS),
                unpack("<6I", bytes(vm.mem_read(sp, 24))), sp, vm.reg_read(UC_ARM_REG_LR))

    def on_code(machine, pc, size, _):
        if pc in faked and faked[pc]:
            calls.append(snap(pc))
            vm.reg_write(UC_ARM_REG_R0, faked[pc].pop(0))
            for reg in (UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R12):
                vm.reg_write(reg, 0xBAD00000 | reg)
            vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            return
        if pc in stops or pc in faked or pc == SENTINEL:
            result["stop"] = snap(pc)
            result["saved"] = tuple(vm.reg_read(r) for r in CALLEE_SAVED)
            vm.emu_stop()
            return
        assert any(s <= pc and pc + size <= e for s, e in code), hex(pc)
        EXECUTED.add(pc)
        if pc in watch:
            calls.append(snap(pc))

    def on_read(machine, access, addr, n, value, _):
        ok = (STACK <= addr < STACK + 0x1000 or OBJ <= addr < OBJ + 0x1000
              or SVC_TABLE <= addr < SVC_TABLE + 0x1000
              or all(a in readable or any(s <= a < e for s, e in code) for a in range(addr, addr + n)))
        assert ok, ("read", hex(addr), n)

    def on_write(machine, access, addr, n, value, _):
        assert STACK <= addr < STACK + 0x1000, ("write", hex(addr), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    if SENTINEL not in stops:
        vm.mem_map(SENTINEL, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.emu_start(entry | 1, 0, count=limit)
    assert "stop" in result, "no stop reached"
    return calls, result["stop"], result["saved"], sp0


# ---------------------------------------------------------------- ENCHANDLER
ENC = 0x639b58fc
LOG_SD = 0x63d5ad58          # logger entry, run as original code (suppressed path)
GUARD, LOGOBJ = 0x64386fac, 0x6438569c
SUPP = LOGOBJ + 0x1908       # logger suppression byte 0x64386fa4 (constructed state: 1)
TAIL = 0x639d2fd0
enc_code = [(0x639b58fc, 0x639b59c8), (0x639d3d68, 0x639d3db4),   # tag function, getter 0x639d3d68
            (0x63d5ad58, 0x63d5ad80), (0x639d3e04, 0x639d3e26), (0x639d3f24, 0x639d3f2c)]  # logger path
FILE, FMT = 0x63f3f7e4, (0x63f3f80c, 0x63f3f825, 0x63f3f845, 0x63f3f865)
print("ENCHANDLER 0x639b58fc")
for ch, seq, stop_param in ((0x05, 0x01, 0x02), (0x80, 0xff, 0x00), (0xff, 0x7f, 0x80), (0x00, 0x00, 0xff)):
    hdr = bytearray(b"\xaa" * 16)
    hdr[8] = ch
    priv = {GUARD: pack("<I", 1), SUPP: b"\x01", OBJ: bytes(hdr),
            OBJ + 0x40: bytes((seq, stop_param, 0xbb, 0xbb))}
    calls, stop, saved, sp0 = run(ENC, (OBJ, OBJ + 0x40), enc_code, [], priv, {}, {TAIL},
                                  limit=2000, watch={LOG_SD})
    sext = ch - 0x100 if ch & 0x80 else ch
    assert [c[0] for c in calls] == [LOG_SD] * 4
    for i, (pc, regs, stk, sp, lr) in enumerate(calls):
        assert regs == (LOGOBJ, 0x68, 2, 0 if i == 0 else 3), (i, [hex(r) for r in regs])
        assert stk[0] == 3 and stk[1] == sext & 0xffffffff and stk[2] == FILE
        assert stk[3] == 0x2c5 + i and stk[4] == FMT[i]
        if i:
            assert stk[5] == (ch, seq, stop_param)[i - 1]
    pc, regs, stk, sp, lr = stop
    assert pc == TAIL and regs[:3] == (ch, seq, stop_param) and sp == sp0 and lr == SENTINEL | 1
    assert saved == tuple(0xC5C50000 | r for r in CALLEE_SAVED)
    print(f"  ch={ch:#04x} seq={seq:#04x} stop={stop_param:#04x}: 4 logger calls run as original code, "
          f"lines 0x2c5..0x2c8, tail B.W {TAIL:#x} r0..r2=({ch:#x},{seq:#x},{stop_param:#x}) sp/lr restored")

for lo, hi, what in ((0x639b58fc, 0x639b59b4, "ENCHANDLER function"), (0x63d5ad58, 0x63d5ad80, "logger 0x63d5ad58"),
                     (0x639d3e04, 0x639d3e24, "0x639d3e04 entry"), (0x639d3f24, 0x639d3f2c, "0x639d3e04 suppressed exit")):
    body = walk(lo, hi)
    assert body <= EXECUTED, sorted(hex(a) for a in body - EXECUTED)
    print(f"  coverage {what}: all {len(body)} instructions {lo:#x}..{max(body):#x} executed")

# ---------------------------------------------------------------- SENSER
LOG_AC = 0x63d5acec          # logger entry, modelled as faked return / accepted tail-call stop
GOT_SVC, GOT_CB = 0x645a8af8, 0x645ab360
print(f"SENSER packaged GOT words: [{GOT_SVC:#x}]={word(GOT_SVC):#x} [{GOT_CB:#x}]={word(GOT_CB):#x}")
svc_chain = {GOT_SVC: pack("<I", SVC_TABLE), SVC_TABLE + 0x14: pack("<I", SVC_TABLE + 0x100),
             SVC_TABLE + 0x100 + 0x1e8: pack("<I", SVC_UNREG | 1),
             SVC_TABLE + 0x100 + 0x1ec: pack("<I", SVC_REG | 1)}

for name, entry, wrapper, svc, fmt_entry, fmt_err, code in (
        ("regist", 0x639def54, 0x635dd490, SVC_REG, 0x63f4c15e, 0x63f4c174,
         [(0x639def54, 0x639def98), (0x635dd490, 0x635dd4ac)]),
        ("unregist", 0x639def98, 0x635dd474, SVC_UNREG, 0x63f4c1a0, 0x63f4c1b8,
         [(0x639def98, 0x639defc8), (0x635dd474, 0x635dd490)])):
    print(f"SENSER {name} {entry:#x} via {wrapper:#x}")
    for arg, inner in ((0x10002010, 0x13579bdf), (0xdeadbeef, 0x80000001)):
        for ret in (0, 1, 0x80000000, 0xffffffff):
            priv = dict(svc_chain)
            priv[OBJ + 0x10] = pack("<I", inner)
            r0 = OBJ + 0x10 if name == "unregist" else arg
            # first LOG_AC arrival (entry banner) is a faked return; a second arrival is a stop
            calls, stop, saved, sp0 = run(entry, (r0,), code, [GOT_SVC, GOT_CB], priv,
                                          {LOG_AC: [0x7e7e7e7e], svc: [ret]}, set(), limit=200)
            assert [c[0] for c in calls] == [LOG_AC, svc]
            assert calls[0][1][0] == fmt_entry
            svc_regs = calls[1][1]
            if name == "regist":
                assert svc_regs == (0x68030c, arg, word(GOT_CB), arg), [hex(x) for x in svc_regs]
            else:
                assert svc_regs[:2] == (0x68030c, inner), [hex(x) for x in svc_regs]
            assert stop[3] == sp0
            assert saved == tuple(0xC5C50000 | r for r in CALLEE_SAVED)
            if ret == 0:
                assert stop[0] == SENTINEL and stop[1][0] == 0
                outcome = "returns to caller with r0=0, no error format"
            else:
                assert stop[0] == LOG_AC and stop[1][0] == fmt_err and stop[4] == SENTINEL | 1
                outcome = f"tail B.W {LOG_AC:#x} r0={fmt_err:#x}, sp/lr restored"
            print(f"  r0={r0:#x} svc r1={svc_regs[1]:#x} svc returns {ret:#x}: {outcome}")
for lo, hi in ((0x639def54, 0x639def82), (0x635dd490, 0x635dd4a4),
               (0x639def98, 0x639defbc), (0x635dd474, 0x635dd488)):
    body = walk(lo, hi)
    assert body <= EXECUTED, sorted(hex(a) for a in body - EXECUTED)
    print(f"  coverage: all {len(body)} instructions {lo:#x}..{max(body):#x} executed")
PYTHON
```

## Receipts

The same script, run twice in a row from a scratch directory with the image path above, exits 0 and prints 32 lines. The stdout SHA-256 is `fd861a0f1a5b195f97868344f583f23313393a511a378dabbbc096f084ba3c22` on both runs. The script text between the heredoc markers has SHA-256 `d6b955a643e2a43c928a7da413019e9f5ef28054d45180bf184c8c17f7ad1737`. Selected lines:

```text
ENCHANDLER 0x639b58fc
  ch=0x05 seq=0x01 stop=0x02: 4 logger calls run as original code, lines 0x2c5..0x2c8, tail B.W 0x639d2fd0 r0..r2=(0x5,0x1,0x2) sp/lr restored
  coverage ENCHANDLER function: all 75 instructions 0x639b58fc..0x639b59b0 executed
  coverage logger 0x63d5ad58: all 18 instructions 0x63d5ad58..0x63d5ad7e executed
  coverage 0x639d3e04 entry: all 11 instructions 0x639d3e04..0x639d3e22 executed
  coverage 0x639d3e04 suppressed exit: all 2 instructions 0x639d3f24..0x639d3f28 executed
SENSER packaged GOT words: [0x645a8af8]=0x635c6000 [0x645ab360]=0x63d61ee3
  coverage: all 19 instructions 0x639def54..0x639def80 executed
  coverage: all 9 instructions 0x635dd490..0x635dd4a2 executed
  coverage: all 14 instructions 0x639def98..0x639defba executed
  coverage: all 9 instructions 0x635dd474..0x635dd486 executed
```

Superseded supporting evidence, not used for the grade: the first version of this record (an unmerged draft; stdout SHA-256 `c4f1d20afba374b097c7e63da895252bbb0d7e6acbd2d556f828c485789a9705`, 29 lines) gave `0x63d5ad58` a faked return in eight ENCHANDLER cases. With the logger as a stop instead, a run covers 21 of the 75 instructions; the 54 instructions `0x639b592e..0x639b59b0` follow the first logger call. The run above replaces those cases.

## Assumptions

- Faked return (SENSER only): the first arrival at `0x63d5acec` acts as an AAPCS callee. It keeps r4-r11 and SP and returns to LR. The replay sets r0 and fills r1-r3/r12 with junk.
- Supplied return: the `SENSER` service target answers with the r0 of each case. Its real behaviour is not modelled.
- Constructed state (ENCHANDLER): the bit-0 word at `0x64386fac` is set (the packaged image holds 0), and the suppression byte `0x64386fa4` is 1. The replay does not show when the camera sets either; with the byte clear, `0x639d3e04` continues past `0x639d3e24` into code that is not replayed here.
- The private object and parameter block are word-aligned. No `LDM`/`STM`/`LDRD`/`STRD` touches them, and the stack is 8-byte aligned.

## Not established

What `0x639d2fd0` does with the three bytes; what the runtime service behind `0x645a8af8` does, which values it returns and what `0x68030c` and `0x63d61ee3` mean to it; what `0x63d5ad58` prints when its suppression byte is clear and who sets that byte; what `0x63d5acec` prints; the clear-bit path of `0x639d3d68`; the callers' arguments at `0x639cdd1a`, `0x63d4e588` and `0x63d4e5a0`; and callers through computed pointers.
