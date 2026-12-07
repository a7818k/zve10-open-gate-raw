# E2722: av-cam shard 9R tags `PK`, `MCSENS` and `MSGIF`: payload-keeper getters, record fill and callback registration replayed

- **ID:** E2722
- **Date:** 2026-11-29
- **Status:** verified offline (static disassembly plus bounded original-code replay)
- **Input:** extracted ILCE-6400 2.00 `av-cam.bin`, flat ORIL image at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. No camera, QEMU, USB or network.
- **Tools:** capstone Thumb disassembly; Unicorn for the replay; the Phase 0 SQLite index (E0759) only as a lead for function starts.
- **Prior state:** the three tags were LOCATED by shard notes only, without an evidence record: `PK` in commit `33b42256`, `MSGIF` in commit `a2e3d86b`, `MCSENS` in commit `df73f2ec`. E1830 section 3.6 lists the `[ERR][MCSENS][CTRLCORE]` string at `0x63ea4a29` with references from `0x63639f74` and `0x63639fb4`. A grep of `docs/evidence` finds no other record naming these tags.

The replay maps only explicit original code windows (each including its literal pool), a private stack and private aligned data pages, bounds each run to 200 instructions, and asserts that every fetch, read and write falls inside the declared windows. Stops are unmapped fetches at a return sentinel or at a declared callee entry. All `LDM`/`STM` bases are 4-byte aligned, so no case depends on Unicorn accepting an access that ARMv7 would fault. The packaged printer `0x63c154f4` (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`) is executed as original code, as in E0776 (EVF). No logger return or external callback is synthesized in the cases that carry a grade; the supplied callee returns used for `MSGIF`/`MCSENS` are labelled as supporting evidence below.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| `PK` | Three `Get` methods (valid copy and invalid print paths), plus their `Set` methods as supporting round trip | 21 | SPEC_READY |
| `MCSENS` | Two `p_prm` record functions (NULL and record paths) and the two `MSGIF` register/unregister functions; ten further newline-terminated `[MCSENS]` strings outside the Phase 0 string table are listed but not replayed | 8 + 10 | DECOMPILED |
| `MSGIF` | Register and unregister functions up to the OS-dispatch callee, and result-to-format selection; four further newline-terminated `[MSGIF]` strings outside the Phase 0 string table are listed but not replayed | 10 | DECOMPILED |

## String reference scan

A whole-image scan at every halfword for PIC pairs (16-bit `LDR rD,[pc,#imm]` or `LDR.W rD,[pc,#imm]` followed within 18 bytes by `ADD rD,pc`), for 32-bit data words equal to the string address, and for `MOVW`/`MOVT` pairs found these references and no others:

- `PK`: `0x63ed0d14` at LDR `0x636eda3c`/ADD `0x636eda3e`; `0x63ed0d4b` at `0x636eda64`/`0x636eda66`; `0x63ed0d7b` at `0x636eda8c`/`0x636eda8e`.
- `MCSENS` (position 1): `0x63ea4a29` at `0x63639f78`/`0x63639f80` and `0x63639fb8`/`0x63639fc0`.
- `MCSENS` (position 0) and `MSGIF`: `0x63ea4f27` at `0x6363a524`/`0x6363a526`; `0x63ea4f49` at `0x6363a52a`/`0x6363a52c`; `0x63ea4f6e` at `0x6363a568`/`0x6363a56a`; `0x63ea4f92` at `0x6363a56e`/`0x6363a570`.

No data word and no `MOVW`/`MOVT` pair holds any of these eight addresses. The Phase 0 `string_tag` table lists exactly these eight strings for the three tags: `PK` 3, `MCSENS` 5 and `MSGIF` 4 (the four `[MCSENS][MSGIF]` strings are tagged under both).

These eight strings are not the whole `[MCSENS]` surface. A whole-image byte search finds 15 strings containing `MCSENS]` and 8 containing `[MSGIF]`. The image holds ten more newline-terminated strings carrying `[MCSENS]`. They are absent from the Phase 0 string table and are not replayed here. Each has the PIC pair below (LDR / `ADD rD,pc`, decoded from the starts of the Phase 0 functions `0x63639ff0`, `0x6363a100` and `0x6363a3e8`):

- six `[MCSENS][CTRLIF]` strings: `0x63ea4a8d` "cmdMode[...] cmd[...] mode[...]" at `0x6363a024`/`0x6363a02e` and `0x6363a136`/`0x6363a140`; `0x63ea4acc` "SENS_CODEC_DIAG_MODE" at `0x6363a076`/`0x6363a07e`; `0x63ea4b00` "SENS_RAM_READ" at `0x6363a094`/`0x6363a09a`; `0x63ea4b2d` "NOT SUPPORTED -- COMMAND ID" at `0x6363a0b6`/`0x6363a0be` and `0x6363a1c4`/`0x6363a1cc`; `0x63ea4b68` "SENS_CODEC_DIAG_MODE Comp" at `0x6363a182`/`0x6363a18a`; `0x63ea4ba0` "SENS_RAM_READ Comp" at `0x6363a1a2`/`0x6363a1a8`;
- four `[MCSENS][MSGIF]` / `[ERR][MCSENS][MSGIF]` strings: `0x63ea4e7a` "Callback!!" at `0x6363a3fe`/`0x6363a402`; `0x63ea4e9a` "ReceiveSync Err" at `0x6363a426`/`0x6363a428` and `0x6363a43c`/`0x6363a43e`; `0x63ea4ec8` "SetDataflowMsg Err" at `0x6363a484`/`0x6363a486`; `0x63ea4ef9` "SetSyncComp Err" at `0x6363a49a`/`0x6363a49c`.

The PIC scan also reports far LDR/ADD candidates for some of these strings (for example LDR `0x63639ddc` with ADD `0x6363a1cc`); those were not checked and are not cited. The grades below do not depend on these ten strings: both tags stay DECOMPILED.

## PK

Strings: `0x63ed0d14` "[TCUB][PK]RecTriggerStartPayloadKeeperImpl Get INVALID", `0x63ed0d4b` "[TCUB][PK]TcFormatPayloadKeeperImpl Get INVALID", `0x63ed0d7b` "[TCUB][PK]TcFrameRatePayloadKeeperImpl Get INVALID".

The three `Get` methods are byte-identical apart from their literal words: `0x636eda24..0x636eda4b`, `0x636eda4c..0x636eda73`, `0x636eda74..0x636eda9b`. Each starts with `LDRB r3,[r0,#0x1c]` before its push (`0x636eda24`), saves r0/r1 in r6/r5, and branches on the byte with `CBZ r3` (`0x636eda2c`). Nonzero: `ADD.W r4,r0,#8`, `LDM r4!,{r0-r3}`, `STM r5!,{r0-r3}`, `LDR r2,[r4]`, `STR r2,[r5]` (`0x636eda2e..0x636eda38`) copy the 0x14 bytes at `this+8..this+0x1b` to `r1+0..r1+0x13`. Zero: `LDR r0,[pc,#8]` + `ADD r0,pc` (`0x636eda3c`/`0x636eda3e`) form the tagged string and `BL 0x63c154f4` (`0x636eda40`) prints it, with r1 still the output pointer; the output buffer is not written. Both paths end with `LDRB r0,[r6,#0x1c]` and `POP` (`0x636eda44`/`0x636eda46`), so the return is the zero-extended byte at `this+0x1c`.

The whole-image scan of BL/BLX/B.W/B<cond>.W encodings finds no direct call to any of the three entries (or their `+2` push addresses). The PIC-pair scan (literal word plus `ADD rD,pc`, LDR within 4,100 bytes before the ADD) finds no pair for the Thumb pointers `0x636eda25`, `0x636eda4d`, `0x636eda75`; its two candidates for the even addresses `0x636eda24` (LDR `0x636ea100`, ADD `0x636ea5e8`) and `0x636eda74` (LDR `0x636eb998`, ADD `0x636ebc78`) are false, because the register is rewritten 129 and 56 times between LDR and ADD. A byte search finds one data word for each Thumb pointer. So the only references found are the vtable words `0x644f0d58 = 0x636eda25`, `0x644f0d80 = 0x636eda4d` and `0x644f0da8 = 0x636eda75` (slot `+0x10` of the vptrs `0x644f0d48`, `0x644f0d70`, `0x644f0d98`). Slot `+0x0c` of the same vptrs holds the `Set` methods `0x63c8e126`, `0x63c8e13e`, `0x63c8e156`, which copy 0x14 bytes from r1 to `this+8` with aligned `LDM`/`STM` (`0x63c8e130`/`0x63c8e132`), store byte 1 at `this+0x1c` (`0x63c8e138`) and return 1.

Replay per class: valid bytes 1, 0x80 and 0xff copy exactly 0x14 bytes, leave the rest of the output and the object untouched, never reach the printer and return the byte; byte 0 reaches `0x63c154f4` with r0 = the class string and r1 = the output pointer (boundary run), runs the original printer to return, leaves the output untouched and returns 0; `Set` followed by `Get` returns 1 and the same payload, and `Set` leaves `this+0..7` and `this+0x1d..0x1f` untouched. Every path of the `PK` code runs as original code without a synthesized return, so the tag is graded SPEC_READY.

## MCSENS

String `0x63ea4a29` "[ERR][MCSENS][CTRLCORE]p_prm is NULL file[%s] func[%s] line[%d]" is used by two call-free functions apart from the printer:

- `0x63639f74`: `CBNZ r1` at `0x63639f76`. If r1 is zero it passes r0 = `0x63ea4a29`, r1 = `0x63ea4a69` "mcSensCtrlCore.cpp", r2 = `0x63eba490` "MCSENSERR McSensCtrlCore::SetCompNormal(OsalResponsePacket*, __uint32_t)", r3 = `0x13` to `0x63c154f4` (`BL` at `0x63639f86`) and returns `0x1f` (`0x63639f8a`). Otherwise (`0x63639f8e..0x63639fa6`) it writes byte `[r1]=8`, byte `[r1+1]=1`, byte `[r1+4]=0`, word `[r1+0xc]=1`, halfword `[r1+6]=0`, word `[r1+8]=0`, byte `[r1+0x10]` = low byte of the word at `r0+0x10`, and returns 0. Bytes `+2`, `+3` and `+5` are not written.
- `0x63639fb4`: same NULL path with r2 = `0x63eba446` "MCSENSERR McSensCtrlCore::SetCompRamRead(OsalResponsePacket*, __uint32_t)" and r3 = `0x43` (`BL` at `0x63639fc6`), returning `0x1f`. Otherwise (`0x63639fce..0x63639fe0`) it writes byte `[r1]=8`, byte `[r1+4]=0`, byte `[r1+1]=0x88`, halfword `[r1+6]=0`, word `[r1+8]=0`, word `[r1+0xc]=0`, returns 0, and does not read r0.

The whole-image BL/B.W scan finds one call to each: `BL 0x63639f74` at `0x6363a176` and `BL 0x63639fb4` at `0x6363a196`, both in the function at `0x6363a100` (decoded from that start), with r0 = `sl+4`, r1 = `sb`, r2 = `fp`. These two functions are replayed completely (NULL path through the original printer and two record cases each, with field words `0x12345678` and `0xffffff80`).

The other four `MCSENS` strings are the `MSGIF` strings; their code is graded in the next section. Because the register/unregister results come from an OS-dispatch callee, `MCSENS` is graded DECOMPILED, not SPEC_READY.

## MSGIF

Strings: `0x63ea4f27` "[MCSENS][MSGIF]reg cb ok [0x%08X]", `0x63ea4f49` "[MCSENS][MSGIF]reg cb err!! [0x%08X]", `0x63ea4f6e` "[MCSENS][MSGIF]unreg cb ok [0x%08X]", `0x63ea4f92` "[MCSENS][MSGIF]unreg cb err!! [0x%08X]".

Both functions have a two-instruction entry before the push that the shard note did not cite. Register path, entry `0x6363a504` (decoded after the literal word at `0x6363a500` that ends the function at `0x6363a4ec`): `ADD.W r2,r0,#0x160`, `MOVS r1,#0`, `PUSH {r4,lr}` (`0x6363a50a`), `BL 0x6363a20c` (`0x6363a50c`). The callee `0x6363a20c` forms `0x64196008` by `LDR r3,[pc,#8]` + `ADD r3,pc` and stores r2 at `[0x64196008 + r1*4]` (`0x6363a210`), so this path writes `r0+0x160` to `0x64196008`. It then calls `0x63a933f4` (`BL` at `0x6363a51c`) with r0 = `0x570254` (literal word at `0x6363a538`, no PC add), r1 = `0x64196000` (`ADD r1,pc` at `0x6363a516`), r2 = `0x6363a4ed` (Thumb pointer, `ADD r2,pc` at `0x6363a51a`), r3 = 0. `MOV r1,r0` and `CBNZ r0` (`0x6363a520`/`0x6363a522`) select `0x63ea4f27` for zero and `0x63ea4f49` otherwise, then `POP.W {r4,lr}` and `B.W 0x63c154f4` (`0x6363a52e`/`0x6363a532`) print it with the callee result as the argument.

Unregister path, entry `0x6363a54c`: the same two instructions and `BL 0x6363a20c` (`0x6363a554`) write `r0+0x160` to `0x64196008`; r1 is loaded from the word at `0x64196000` (`ADD r1,pc` at `0x6363a55c`, `LDR r1,[r1]` at `0x6363a55e`), r0 = `0x570254`, and `BL 0x63a933d0` (`0x6363a560`) is followed by the same selection (`CBNZ` at `0x6363a566`) of `0x63ea4f6e`/`0x63ea4f92` and `B.W 0x63c154f4` at `0x6363a576`.

Callers found by the whole-image BL/B.W scan: `B.W 0x6363a504` at `0x63c15e1e` with r0 = `r4+0x2c4`, in the function at `0x63c15e04`; `BL 0x6363a54c` at `0x63c15e28` with r0 = `r0+0x2c4`, in the function at `0x63c15e22`. The scan's only hit on `0x6363a552` (`0x63ccf344`) is the second halfword of `BL 0x6375de1c` at `0x63ccf342` (decoded from the function start `0x63ccefde`), not an instruction; no hit targets `0x6363a50a`.

The callees `0x63a933f4` and `0x63a933d0` call `0x635dd490` and `0x635dd474`, which load a table pointer through a GOT-relative word and dispatch with `BLX` through slot `+0x1ec` (`0x635dd4a0`) and `+0x1e8` (`0x635dd484`) of a run-time table. The chain is [[`0x645a21e4` + `0x6914`] + `0x14`] + `0x1ec`, by LDR/LDR/ADD/LDR/LDR/LDR.W at `0x635dd492..0x635dd49c` (literals `0x635dd4a4` = `0x00fc4d4a`, `0x635dd4a8` = `0x6914`), and the same chain with `+0x1e8` at `0x635dd476..0x635dd480` (literals `0x635dd488` = `0x00fc4d66`, `0x635dd48c` = `0x6914`). The callees `0x63a933f4`/`0x63a933d0` then translate the result in `0x63a93398`. That table is not in the image, so the callee result cannot be produced by original code here.

Replay: original code runs from each entry to the callee boundary and verifies the table write (only `0x64196008` changes in its page, the object page is untouched) and the callee arguments. Supporting evidence only (synthesized): resuming at the original return address with supplied r0 values 0, 1, `0x7fffffff` and `0xffffffe0` reaches `0x63c154f4` with r0 = the ok string for 0 and the err string otherwise, r1 = the supplied value and LR = the caller's return. These cases use a synthesized callee return, so `MSGIF` (and `MCSENS`, which contains these functions) stay DECOMPILED. Replaying `0x63a933f4`/`0x63a933d0` through their dispatch table without synthesis would raise both grades.

## Standalone verification

From the checkout root, supply the locally extracted av-cam image and a Python with Unicorn. The script loads only explicit original code pages and private state.

```sh
.venv/bin/python - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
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
BASE, STACK, SENTINEL, OBJ, OUT = 0x635c6000, 0x10000000, 0x10001000, 0x10002000, 0x10003000
STUB = (0x63c154f4, 0x63c154fc)            # packaged printer: push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr
REGS = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
word = lambda va: unpack_from("<I", data, va - BASE)[0]
cases = 0


def run(entry, args, code, rw, boundary=(), resume=None):
    """Run original Thumb code from entry. code: executable/readable image windows.
    rw: {page: bytes} private writable pages. boundary: callee entries that stop the run.
    resume: r0 supplied at the original return address after a boundary stop (labelled)."""
    global cases
    cases += 1
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in sorted({a & ~0xfff for s, e in code for a in (s, e - 1)}):
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    vm.mem_map(STACK, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    for page, init in rw.items():
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_write(page, init.ljust(0x1000, b"\xcc"))
    for reg, val in zip(REGS, args):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    trace, stops = [], []

    def fetch(m, pc, n, _):
        assert any(s <= pc and pc + n <= e for s, e in code), hex(pc)
        trace.append(pc)

    def access(m, kind, addr, n, v, _):
        ok = STACK <= addr and addr + n <= STACK + 0x1000
        ok |= any(p <= addr and addr + n <= p + 0x1000 for p in rw)
        if kind == u.UC_MEM_READ:
            ok |= any(s <= addr and addr + n <= e for s, e in code)
        assert ok, (kind, hex(addr), n)

    def stop(m, kind, addr, n, v, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr in (SENTINEL, *boundary), hex(addr)
        stops.append((addr, tuple(vm.reg_read(r) for r in REGS), vm.reg_read(UC_ARM_REG_LR)))
        return False

    vm.hook_add(u.UC_HOOK_CODE, fetch)
    vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, access)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, stop)
    pc = entry | 1
    while True:
        try:
            vm.emu_start(pc, 0, count=200)
        except u.UcError as err:
            assert err.errno == u.UC_ERR_FETCH_UNMAPPED
        assert stops and len(trace) < 200
        if stops[-1][0] == SENTINEL or resume is None:
            break
        vm.reg_write(UC_ARM_REG_R0, resume)          # supplied callee return (labelled)
        pc, resume = stops[-1][2], None
    mem = {p: bytes(vm.mem_read(p, 0x1000)) for p in rw}
    return stops, trace, mem


# PK: three Get methods (vptr+0x10) and their Set methods (vptr+0x0c), entries read from the vtables
for vptr, fmt in ((0x644f0d48, 0x63ed0d14), (0x644f0d70, 0x63ed0d4b), (0x644f0d98, 0x63ed0d7b)):
    get, put = word(vptr + 0x10) & ~1, word(vptr + 0x0c) & ~1
    code = [(get, get + 0x28), (put, put + 0x18), STUB]
    payload = bytes(range(0x41, 0x55))
    for valid in (1, 0x80, 0xff):
        obj = bytes(8) + payload + bytes([valid]) + b"\x5a\x5a\x5a"
        stops, trace, mem = run(get, (OBJ, OUT), code, {OBJ: obj, OUT: b""})
        assert stops == [(SENTINEL, stops[0][1], stops[0][2])] and stops[0][1][0] == valid
        assert STUB[0] not in trace and mem[OUT][:0x14] == payload and mem[OUT][0x14:0x40] == b"\xcc" * 0x2c
        assert mem[OBJ][:0x20] == obj
    obj = bytes(8) + payload + b"\x00\x5a\x5a\x5a"
    stops, trace, mem = run(get, (OBJ, OUT), code, {OBJ: obj, OUT: b""})
    assert stops[0][0] == SENTINEL and stops[0][1][0] == 0 and STUB[0] in trace
    assert mem[OUT][:0x40] == b"\xcc" * 0x40 and mem[OBJ][:0x20] == obj
    printed = [t for t in trace if t == STUB[0]]
    assert len(printed) == 1
    # recompute the r0 passed to the packaged printer from the original PIC pair
    stops2, _, _ = run(get, (OBJ, OUT), [(get, get + 0x28)], {OBJ: obj, OUT: b""}, boundary=(STUB[0],))
    assert stops2[0][0] == STUB[0] and stops2[0][1][0] == fmt and stops2[0][1][1] == OUT
    # Set then Get: original setter writes payload and valid byte 1, getter returns it
    stops, _, mem = run(put, (OBJ, OUT), code, {OBJ: b"\xa5" * 0x20, OUT: payload})
    assert stops[0][0] == SENTINEL and stops[0][1][0] == 1
    assert mem[OBJ][8:0x1c] == payload and mem[OBJ][0x1c] == 1 and mem[OBJ][:8] == b"\xa5" * 8
    assert mem[OBJ][0x1d:0x20] == b"\xa5" * 3
    stops, _, out = run(get, (OBJ, OUT), code, {OBJ: mem[OBJ][:0x20], OUT: b""})
    assert stops[0][1][0] == 1 and out[OUT][:0x14] == payload
    print("PK get %#x set %#x: valid 1/0x80/0xff copy 0x14 bytes and return the byte; "
          "0 prints %#x via original stub and returns 0" % (get, put, fmt))

# MCSENS p_prm functions
code = [(0x63639f74, 0x63639ff0), STUB]
for entry, func, line, rec in (
        (0x63639f74, 0x63eba490, 0x13, {0: 8, 1: 1, 4: 0, 6: 0, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
                                         12: 1, 13: 0, 14: 0, 15: 0, 16: 0x78}),
        (0x63639fb4, 0x63eba446, 0x43, {0: 8, 1: 0x88, 4: 0, 6: 0, 7: 0, 8: 0, 9: 0, 10: 0, 11: 0,
                                         12: 0, 13: 0, 14: 0, 15: 0})):
    stops, trace, _ = run(entry, (OBJ, 0), [(0x63639f74, 0x63639ff0)], {OBJ: b""}, boundary=(STUB[0],))
    assert stops[0][0] == STUB[0] and stops[0][1] == (0x63ea4a29, 0x63ea4a69, func, line)
    stops, trace, _ = run(entry, (OBJ, 0), code, {OBJ: b""})
    assert stops[0][0] == SENTINEL and stops[0][1][0] == 0x1f
    for field in (0x12345678, 0xffffff80):
        stops, trace, mem = run(entry, (OBJ, OUT), code, {OBJ: bytes(16) + pack("<I", field), OUT: b""})
        assert stops[0][0] == SENTINEL and stops[0][1][0] == 0 and STUB[0] not in trace
        want = bytearray(b"\xcc" * 0x20)
        for k, v in rec.items():
            want[k] = v
        if 16 in rec:
            want[16] = field & 0xff
        assert mem[OUT][:0x20] == bytes(want), mem[OUT][:0x20].hex()
    print("MCSENS %#x: NULL record prints (0x63ea4a29, 0x63ea4a69, %#x, %#x) and returns 0x1f; "
          "record %s" % (entry, func, line, bytes(want[:0x11]).hex()))

# MSGIF / MCSENS register and unregister paths (pre-push entries 0x6363a504 and 0x6363a54c)
code = [(0x6363a504, 0x6363a58c), (0x6363a20c, 0x6363a21c), STUB]
for entry, callee, ok, err, handle in ((0x6363a504, 0x63a933f4, 0x63ea4f27, 0x63ea4f49, None),
                                       (0x6363a54c, 0x63a933d0, 0x63ea4f6e, 0x63ea4f92, 0x13572468)):
    bss = b"" if handle is None else pack("<I", handle)
    stops, _, mem = run(entry, (OBJ,), code, {OBJ: b"", 0x64196000: bss}, boundary=(callee,))
    expect = (0x570254, 0x64196000, 0x6363a4ed, 0) if handle is None else (0x570254, handle)
    assert stops[0][0] == callee and stops[0][1][:len(expect)] == expect
    assert unpack_from("<I", mem[0x64196000], 8)[0] == OBJ + 0x160
    assert mem[0x64196000][:8] == (bss or b"\xcc" * 4).ljust(8, b"\xcc")
    assert mem[0x64196000][12:] == b"\xcc" * (0x1000 - 12) and mem[OBJ] == b"\xcc" * 0x1000
    for supplied in (0, 1, 0x7fffffff, 0xffffffe0):    # supplied callee return (synthesized, supporting only)
        stops, trace, _ = run(entry, (OBJ,), code[:2], {OBJ: b"", 0x64196000: bss},
                              boundary=(callee, STUB[0]), resume=supplied)
        assert [s[0] for s in stops] == [callee, STUB[0]]
        assert stops[1][1][:2] == ((ok if supplied == 0 else err), supplied) and stops[1][2] == SENTINEL | 1
    print("MSGIF %#x: table word 0x64196008 = r0+0x160, callee %#x args %s; "
          "supplied 0 -> %#x, nonzero -> %#x" % (entry, callee, tuple(hex(x) for x in expect), ok, err))
print("cases", cases)
PYTHON
```

## Receipts

Two runs print the same seven summary lines and `cases 39` (21 `PK`, 8 `MCSENS` record functions, 10 register/unregister). Stdout SHA-256 of both runs: `6cb8806988bb3b78693b7524647047766d84f53924f83242e6ffe2a85e3239e3`.

## Assumptions

- Object and output buffers are 4-byte aligned, as the `LDM`/`STM` in the `PK` methods require on ARMv7; the singleton addresses cited by the earlier `PK` note (`0x641b41a0`, `0x641b4178`, `0x641b41cc`) are 4-byte aligned; that these are the run-time objects is taken from that note and was not re-derived here.
- The BSS page at `0x64196000` is zero in the image file; the unregister case supplies `0x13572468` as constructed state for the word at `0x64196000`.

## Not established

- What the 0x14-byte kept payloads of the three `PK` classes contain, and the message flow that calls `Get` before `Set`.
- What `MCSENS` stands for, what the record fields written by `0x63639f74`/`0x63639fb4` mean, and what the caller at `0x6363a100` does with the `0x1f` return.
- What the run-time table slots `+0x1e8`/`+0x1ec` behind `0x635dd474`/`0x635dd490` do, what `0x570254` identifies, what writes the word at `0x64196000`, and what the function at Thumb pointer `0x6363a4ed` does.
