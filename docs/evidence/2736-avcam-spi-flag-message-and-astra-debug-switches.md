# E2736 - SPI flag and message functions and ASTRA debug switches

Date: 2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. Input is the extracted ORIL image `nflasha3/av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Instructions were decoded with capstone from function entries confirmed by the caller scans below, and executed with Unicorn 2.1.4. The Phase 0 SQLite index (`avcam_map.sqlite`, local build, not committed) was a lead for string sites and function bounds. Every address below can be re-decoded with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Two tags of shards S2F (SPI) and S2C (ASTRA). SPI was LOCATED. ASTRA is graded DECOMPILED on main by [E2281](2281-avcam-astra-crop-selector-and-flow-label.md), which was merged after this record was drafted; the ASTRA cases below are supporting evidence for that grade and this record does not change the ASTRA shard entry. Neither shard note cited a record that contains these string sites: SPI cited [E0715](0715-qemu-f01-playback-capture-uhs-mmio-and-kexec-prereqs.md), a QEMU record on the 256-byte sub-micro SPI slot model, and ASTRA cited [E9105](9105-a6100-rcraw-aif-w2-and-fopd-gates.md), an ILCE-6100 record on the Astra/SyncGetPrcFlow gate. [E1969](1969-avcam-glee-reg-pnlevf-sio-tag-replay.md) listed the six SPI strings as not analysed. The sites are therefore located here. The table follows the E0776 and E1969 grading: SPEC_READY when every path of the tag's code is replayed as original code without a constructed callee result, DECOMPILED when all paths are decompiled and the paths after an external call are replayed only with constructed results. The standalone replay below runs 70 bounded cases. It loads the original code pages, executes the original stub logger 0x63c154f4 (push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr), stops at listed boundary entries, and asserts that every fetch, read and write stays inside the listed windows.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| SPI | The four functions that hold the six strings: flag-clear helper 0x63a5dcfc, request submit 0x63a5dd40, flag-set function 0x63a5de84 and task loop 0x63a5df40. Every path decompiled; entry paths replayed to the first external call; post-call paths replayed with constructed results | 56 | DECOMPILED |
| ASTRA | Function 0x638aa590 (debug switch bit 0) and the debug gate 0x6392cfe4..0x6392d012 at the entry of 0x6392cfe4 (switch bit 4). The store after the logger call in the gate is replayed only with a constructed logger return | 14 | DECOMPILED |

## String-site scans

Method (as in E1969): (a) 4-byte words at any byte alignment in the whole file equal to the string address, absolute or minus the base; (b) PIC pairs, i.e. an `ADD Rd, PC` whose PC-relative LDR or LDR.W of the same register lies within 1,100 bytes before it and whose literal plus (ADD address + 4) equals the string address; (c) Phase 0 `string_ref` rows. Every reported pair was re-decoded from its function start. A byte search of the whole file finds exactly 6 strings containing `[SPI]` and exactly 2 containing `[ASTRA]`, equal to the shard counts.

- SPI: one PIC site per string, no data word, no Phase 0 row. 0x63f5eb45 ("[SPI] sys_spi_clr_flg err %x =  %x") LDR 0x63a5dd22 / ADD 0x63a5dd26; 0x63f5eb68 ("[SPI]osal_valloc_msg %08x") 0x63a5ddc8 / 0x63a5ddca; 0x63f5eb82 ("[SPI] osal_snd_msg %x") 0x63a5ddfc / 0x63a5ddfe; 0x63f5eb98 ("[SPI] osal_free_msg %x") 0x63a5de18 / 0x63a5de1a; 0x63f5ebaf ("[SPI] sys_spi_set_flg err %x =  %x") 0x63a5df12 / 0x63a5df16; 0x63f5ebd2 ("[SPI] sys_spi_wai_flg err %x =  %x") 0x63a5dffa / 0x63a5dffe.
- ASTRA: 0x63f06bc5 ("FW: [ASTRA][DEBUG SW 01] Capture Crop Type: %d") LDR 0x638aa5ac / ADD 0x638aa5ae. 0x63f19068 ("FW: [ASTRA][DEBUG SW 01] FC::Api::SyncGetPrcFlowInfo") LDR 0x6392d004 / ADD 0x6392d006. The scan also reported LDR 0x6392caca / ADD 0x6392ccc8; decoded in the Phase 0 function 0x6392ca34, the ADD's own LDR is at 0x6392ccc6 and resolves a GOLFSHOT string (0x63f18f78), so it is a scanner false positive. One base-relative word 0x00953068 sits at 0x63a4bbf8 in the literal pool after `pop {r4,r5,pc}` at 0x63a4bbf6 of function 0x63a4b894; no PIC pair found by scan (b) forms the string from it. Phase 0 has no row for either string.

Caller scans for each function entry: 32-bit BL, BLX, B.W and B<cond>.W encodings decoded at every halfword of 0x635c6000..0x63dd6000, 4-byte words at any alignment equal to the Thumb pointer (absolute and base-relative) in the whole file, and the PIC-pair scan for the Thumb pointer. The halfword scan also reports a BLX at 0x63650d3c to 0x63a5dd40; decoded from 0x63650d3a it is the second half of a BL to 0x63d5ad58, so it is a false positive.

## SPI

The functions share two tables. 0x64559898 holds two 16-byte channel entries in the image: channel 0 (7, 0x020e05ef, 0x020e05ec, 0) and channel 1 (9, 0x020e05f0, 0x020e05ed, 0); the code passes word +0 to the flag calls, word +4 to 0x63d7aa1e and 0x63d7aa5e and word +8 to the message calls, and keeps a runtime word at +0xc. 0x6439f790 holds two 32-byte slots, and 0x6439f784 two words. The pattern table 0x63e30084 is (1, 2, 3, 2, 1) and 0x63e30098 is (0xfffffffe, 0xfffffffd, 0xfffffffc, 0xfffffffd, 0xfffffffe), the bitwise complement of each entry. The out-of-range values are 3 and 0xfffffffc, also complements. All external callees are OSAL service-table thunks of the shape E1969 described for 0x635dd490: they load the word at 0x645a21e4 + 0x6914, then its word +0x14, then a slot word, and call it. The slots are +0xa0 (0x635dcf4c), +0x9c (0x635dcf30), +0xa4 (0x635dcf68, which also forwards its stack argument), +0x1e0 (0x635dd43c) and +0x16c (0x635dd27c). The SPI report texts name the first three sys_spi_clr_flg, sys_spi_set_flg and sys_spi_wai_flg, and name 0x635dd4ac, 0x635dd3e8 and 0x635dd4c8 osal_valloc_msg, osal_snd_msg and osal_free_msg as the SIO reports in E1969 do; the callee bodies were not replayed.

Init 0x63a5e068 (BL at 0x635ddb20) calls 0x63a5d5d4 and 0x63a5d634, calls 0x63a5dcfc with (0, 2) and (1, 2) (BL 0x63a5e076, 0x63a5e07e), then tail-calls 0x635dd490 (B.W 0x63a5e092) with r0 = 0x020e05eb (literal via LDR 0x63a5e088), r1 = 0x6439f78c (PIC 0x63a5e082/0x63a5e08a), r2 = 0x63a5dd41 (PIC 0x63a5e084/0x63a5e08c) and r3 = 0.

**Flag-clear helper 0x63a5dcfc** (r0 = ch, r1 = m). The entry `cmp r1,#4` precedes the push at 0x63a5dcfe; the BLs at 0x63a5e01a, 0x63a5e076 and 0x63a5e07e target it, and no data word or PIC pair forms 0x63a5dcfd. For m <= 4 (BHI at 0x63a5dd02) LDR.W at 0x63a5dd08 loads the clear pattern 0x63e30098[m], otherwise MVN at 0x63a5dd0e gives 0xfffffffc. BL 0x635dcf4c at 0x63a5dd1a passes the channel word +0 and the pattern. A zero result returns 0 (0x63a5dd30); a nonzero result tail-calls the stub (B.W 0x63a5dd2c) with (0x63f5eb45, ch, result), which returns 0.

**Request submit 0x63a5dd40** (r0 = 32-byte request). Its only reference found is the Thumb pointer passed by init. STRB at 0x63a5dd48 clears status byte req+1. Channel byte req+0 above 1 (CMP/BLS at 0x63a5dd4a/0x63a5dd4c) gives status 4. Mode u32 req+4:
- 0: BL 0x63d7aa1e at 0x63a5dd60 with word +4 of the channel entry. STR at 0x63a5dd6a then clears the entry's +0xc whatever the result. 0xfffffc02 gives status 3, another nonzero result status 1. Zero copies the request to slot 0x6439f790 + 32*ch (LDM/STM 0x63a5dd82..0x63a5dd92), stores req+0x18 at 0x6439f784 + 4*ch (STR.W 0x63a5dd9e), calls 0x63a5dc74 with the slot (BL 0x63a5dda6) and stores the low byte of its result as status (STRB 0x63a5ddaa).
- 1: BL 0x635dd4ac at 0x63a5ddc0 with (word +8, sp+4, 0x20). Nonzero: report (0x63f5eb68, result) at 0x63a5ddcc, status 1. Zero: copy the request into the buffer returned at sp+4 (0x63a5ddd8..0x63a5dde6), BL 0x635dd3e8 at 0x63a5ddf4 with (word +8, buffer). Nonzero: report (0x63f5eb82, result) at 0x63a5de00, status 1, BL 0x635dd4c8 at 0x63a5de10 with (word +8, buffer), and report (0x63f5eb98, result) at 0x63a5de1c if that is nonzero.
- any other mode: status 4 (0x63a5de22).

**Flag-set function 0x63a5de84** (r0 = ch, r1 = bits). LDR and LSLS precede the push.w at 0x63a5de88. The B.W at 0x63d7ab2e (in 0x63d7ab2a: r1 = caller r0, r0 = 1) and at 0x63d7ab36 (in 0x63d7ab32: r0 = 0) are the branches to it found; the Thumb pointers 0x63d7ab2b and 0x63d7ab33 of those wrappers are formed by PIC pairs at 0x63a5dc1a/0x63a5dc20, 0x63a5dc40/0x63a5dc46 and 0x63a5dc0e/0x63a5dc12, 0x63a5dc34/0x63a5dc38.
- Slot word +4 nonzero (LDR 0x63a5de94): BL 0x635dd27c at 0x63a5def4 with r0/r1 unchanged. Both outcomes of the CBZ at 0x63a5defa load the same base 0x64559898 (PIC 0x63a5defc/0x63a5defe and 0x63a5df02/0x63a5df04), so its result does not change the next call. BL 0x635dcf30 at 0x63a5df0a passes the channel word +0 and the bits. Zero returns; nonzero tail-calls the stub (B.W 0x63a5df1c) with (0x63f5ebaf, ch, result).
- Slot word +4 zero and slot word +0x10 equal to 2: ORR/STR at 0x63a5deaa/0x63a5deae OR the bits into entry +0xc. The function returns unless the result equals 3 (CMP/BNE 0x63a5deb0/0x63a5deb2).
- Otherwise, and on 3: STR at 0x63a5deca clears entry +0xc. BL 0x63d7aa62 and BL 0x63d7aa48 with the slot (0x63a5dece, 0x63a5ded4) follow, then BL 0x63d7aa5e at 0x63a5dee6 with word +4 of the entry selected by slot byte 0. A nonzero slot word +0x1c is called with slot byte 1 (BLX r4 at 0x63a5deee). The function then returns.

**Task loop 0x63a5df40** (r0 = argument whose byte 0 is ch). BL at 0x63d7ab4c (in 0x63d7ab3a, after BL 0x63a5e4a4, byte 0 = 0) and BL at 0x63d7ab62 (in 0x63d7ab54, byte 0 = 1) call it; the Thumb pointers 0x63d7ab3b and 0x63d7ab55 are data words at 0x64508e2c and 0x64508ec8. The loop head is 0x63a5df46:
- BL 0x635dd43c at 0x63a5df58 with (word +8, sp+0xc, 0xffffffff), then BL 0x63d7aa1e at 0x63a5df64 with word +4.
- Nonzero: BL 0x635dd4c8 at 0x63a5df76 with (word +8, message at sp+0xc), back to the head.
- Zero: copy the 32-byte message into slot ch (0x63a5df88..0x63a5df98), store its +0x18 at 0x6439f784 + 4*ch (STR.W 0x63a5dfae), free the message (BL 0x635dd4c8 at 0x63a5dfb4) and call 0x63a5dc74 with the slot (BL 0x63a5dfbe). Nonzero returns to the head.
- Zero: with slot byte 0 as index s and slot word +0x10 as k, BL 0x635dcf68 at 0x63a5dff2 passes (word +0 of entry s, 0x63e30084[k] for k <= 4 else 3, 0, sp+8) and the stack word 0xffffffff. A nonzero result is reported with (0x63f5ebd2, s, result) by BL 0x63a5e000, and execution continues either way: BL 0x63d7a988 with s (0x63a5e010), BL 0x63a5dcfc with (s, k) (0x63a5e01a), BL 0x63d7aa62 and 0x63d7aa48 with the slot (0x63a5e020, 0x63a5e026), BL 0x63d7aa5e with word +4 of entry s (0x63a5e03a), and BLX of a nonzero slot word +0x1c with r0 = 0 (0x63a5e044), then back to the head.

Replay without constructed results (26 runs): 0x63a5dcfc for channels 0 and 1 with m = 0..5 and 0xffffffff stops at 0x635dcf4c with the channel word and the expected pattern; 0x63a5dd40 with channel 2 or 0xff or mode 2 or 0xffffffff returns status 4 without a call, and channels 0 and 1 stop at 0x63d7aa1e (mode 0) or 0x635dd4ac (mode 1) with status 0; 0x63a5de84 with slot word +4 = 1 stops at 0x635dd27c; 0x63a5df40 stops at 0x635dd43c for both channels. Replay with constructed results (30 runs): the boundary sets r0 (and for 0x635dd4ac or 0x635dd43c writes a buffer pointer to [r1]) and returns to LR. They cover both clear-helper outcomes, every status value of the request submit including the cleared +0xc word, the valloc, send and free reports, the 0x635dd27c result independence, the OR-to-3 condition, the callback with slot byte 1, one iteration of each loop branch for k = 0, 2, 4, 5 and 0xffffffff, the wait report and the clear call with the complement pattern. In all runs the message byte 0 equals the channel.

## ASTRA

Both strings print through the common logger 0x6393ff0c, an accepted stop in E0769 and E0771. Its body calls 0x63ab877c, 0x63abea24 and twice 0x6393f794, and is not replayed. The word at 0x645a21e4 + 0x49fc is 0x643334e8 in the image (G below); both functions read the switch byte G+0xe6.

**0x638aa590** (r0 = object). The entry follows `pop {r4,r5,r6,pc}` at 0x638aa586 and a literal pool; the only branch to it found is the tail B.W at 0x638aa816 at the end of 0x638aa5c4, which passes r4 as r0 and the caller's LR. No data word or PIC pair forms 0x638aa591. LDR/ADD/LDR at 0x638aa590..0x638aa596 load G, and LDRB.W at 0x638aa598 the switch byte. Bit 0 clear (TST/BEQ 0x638aa59c/0x638aa5a0) returns with `bx lr` at 0x638aa5b4. Bit 0 set: AND/ASRS at 0x638aa5a2/0x638aa5a6 form (byte & 6) >> 1, STR.W at 0x638aa5a8 stores it at object+0x580, and the B.W at 0x638aa5b0 tail-calls 0x6393ff0c with (0x63f06bc5, that value). Every path of this function ends in a return or the logger tail call.

**0x6392cfe4** (r0 = object, r1). Eleven BLs target 0x6392cfe4 (0x638fdb9e, 0x638fed86, 0x638ffe98, 0x63901548, 0x63907342, 0x639088a4, 0x63910282, 0x63914124, 0x63917c9e, 0x6391b82e, 0x6391e012), so the entry is three instructions before the push.w at 0x6392cfea that Phase 0 indexed. LDRB.W at 0x6392cff6 keeps object byte +0x63e in r6 and LDRB.W at 0x6392cffa reads the switch byte. Bit 4 clear (TST/BEQ 0x6392cffe/0x6392d002) continues at 0x6392d012. Bit 4 set calls 0x6393ff0c with 0x63f19068 (BL 0x6392d008), then MOVS/STRB.W at 0x6392d00c/0x6392d00e set object+0x63e to 1. At 0x6392d012 both paths call the ARM routine 0x63ab877c with (sp+0x1c, 0, 0x3c) (BLX at 0x6392d018), and LDRB.W at 0x6392d01c reads +0x63e again: zero branches to 0x6392d20e (BEQ.W at 0x6392d022). The body from 0x6392d012 holds no ASTRA string (scans above) and is outside this tag's surface.

Replay: 8 runs of 0x638aa590 with switch bytes 0x00, 0x01, 0x03, 0x05, 0x07, 0xf8, 0xfe, 0xff. Even bytes return with r0 unchanged and object+0x580 untouched. Odd bytes store (byte & 6) >> 1 and stop at 0x6393ff0c with that value in r1 and the caller's LR. 6 runs of the gate: 4 without constructed results (switch 0x00 and 0xef stop at the BLX target 0x63ab877c with (sp+0x1c, 0, 0x3c) and +0x63e unchanged; 0x10 and 0xff stop at 0x6393ff0c with 0x63f19068 and LR 0x6392d00d, +0x63e unchanged) and 2 with a constructed logger return of 0 (switch 0x10 and 0xff: +0x63e becomes 1, r6 keeps the entry value, stop at 0x63ab877c). Running 0x6393ff0c to its return as original code would remove the constructed return and raise the grade; the store at 0x6392d00e is code after the logger that is reached only through that return (DepthMap precedent in E0776).

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image and a Python with Unicorn 2.1.4. The script maps only original code pages listed per case, constructed private state, a stack and a return sentinel; it does not modify the image. Request, slot, message and object fixtures are 4-byte aligned, so the LDM/STM copies run on aligned bases.

```sh
python -I - path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_R6,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, STOP, PRIV = 0x635c6000, 0x10000000, 0x0e000000, 0x0f000000, 0x20000000
STUB = 0x63c154f4                     # four-instruction stub logger, executed as original code
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
word = lambda va: unpack_from("<I", data, va - BASE)[0]
cases = 0
mark = [0]


def runs():
    n, mark[0] = cases - mark[0], cases
    return n


def run(entry, regs, code, rd=(), wr=(), mem=None, stops=(), returns=None):
    """Bounded run of original code; returns (stop, offers, calls, vm).
    stops: entry addresses treated as boundaries. returns: {addr: f(vm, args, n)} gives a
    constructed r0 for the n-th visit (labelled in the record) or None to stop there."""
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
    for reg, val in zip(R, regs):
        vm.reg_write(reg, val)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x1800)
    vm.reg_write(UC_ARM_REG_LR, SENT | 1)
    inside = lambda a, n, rs: any(lo <= a and a + n <= hi for lo, hi in rs)
    stk = [(STACK, STACK + 0x2000)]
    offers, calls, stop, visits = [], [], [], {}

    def on_code(m, pc, n, _):
        if pc in stops:
            args = tuple(vm.reg_read(r) for r in R)
            visits[pc] = visits.get(pc, 0) + 1
            ret = returns[pc](vm, args, visits[pc]) if pc in returns else None
            if ret is not None:          # constructed boundary result
                calls.append((pc,) + args)
                vm.reg_write(UC_ARM_REG_R0, ret)
                vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            else:
                stop.append((pc,) + args + (vm.reg_read(UC_ARM_REG_LR),))
                vm.reg_write(UC_ARM_REG_PC, STOP | 1)
            return
        assert inside(pc, n, code), hex(pc)
        if pc == STUB:
            offers.append(tuple(vm.reg_read(r) for r in R))

    def on_read(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, code) or inside(a, n, rd) or inside(a, n, wr), ("read", hex(a), n)

    def on_write(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, wr), ("write", hex(a), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    try:
        vm.emu_start(entry | 1, 0, count=4000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    pc = vm.reg_read(UC_ARM_REG_PC)
    if not stop:
        assert pc == SENT, hex(pc)       # normal return to the synthetic caller
        stop = [(SENT, vm.reg_read(UC_ARM_REG_R0))]
    else:
        assert pc == STOP
    return stop[0], offers, calls, vm


const = lambda value: (lambda vm, args, n: value)

# ---------------------------------------------------------------- SPI
TAB, SLOT, AUX = 0x64559898, 0x6439f790, 0x6439f784      # channel table, two 32-byte slots, two words
WAIT_PAT, CLR_PAT = 0x63e30084, 0x63e30098
CLR, SET, WAI, RCV = 0x635dcf4c, 0x635dcf30, 0x635dcf68, 0x635dd43c
VALLOC, SND, FREE, F27C = 0x635dd4ac, 0x635dd3e8, 0x635dd4c8, 0x635dd27c
A1E, A62, A48, A5E, A988, DC74 = 0x63d7aa1e, 0x63d7aa62, 0x63d7aa48, 0x63d7aa5e, 0x63d7a988, 0x63a5dc74
CB = 0x0d000000                       # constructed callback address (stop)
SPI_CODE = [(0x63a5dcfc, 0x63a5dd40), (0x63a5dd40, 0x63a5de48), (0x63a5de84, 0x63a5df40),
            (0x63a5df40, 0x63a5e068), (STUB, STUB + 8)]
SPI_RD = [(WAIT_PAT, WAIT_PAT + 20), (CLR_PAT, CLR_PAT + 20)]
SPI_WR = [(TAB, TAB + 0x20), (SLOT, SLOT + 0x40), (AUX, AUX + 8), (PRIV, PRIV + 0x100)]
SPI_STOPS = (CLR, SET, WAI, RCV, VALLOC, SND, FREE, F27C, A1E, A62, A48, A5E, A988, DC74, CB)
tab = [unpack_from("<4I", data, TAB + 16 * ch - BASE) for ch in range(2)]
assert tab == [(7, 0x020e05ef, 0x020e05ec, 0), (9, 0x020e05f0, 0x020e05ed, 0)]
wait_pat = [word(WAIT_PAT + 4 * i) for i in range(5)]
clr_pat = [word(CLR_PAT + 4 * i) for i in range(5)]
assert wait_pat == [1, 2, 3, 2, 1] and clr_pat == [(~p) & 0xffffffff for p in wait_pat]


def spi(entry, regs, mem=None, returns=None):
    return run(entry, regs, SPI_CODE, SPI_RD, SPI_WR, mem, SPI_STOPS, returns)


# F1 0x63a5dcfc(ch, m): pattern lookup and clear call
for ch in (0, 1):
    for m in (0, 1, 2, 3, 4, 5, 0xffffffff):
        stop, offers, _, _ = spi(0x63a5dcfc, (ch, m))
        assert stop[:3] == (CLR, tab[ch][0], clr_pat[m] if m <= 4 else 0xfffffffc) and not offers
for ret, logs in ((0, []), (0xfffffff7, [(0x63f5eb45, 1, 0xfffffff7)])):
    stop, offers, calls, _ = spi(0x63a5dcfc, (1, 2), returns={CLR: const(ret)})
    assert stop == (SENT, 0) and [o[:3] for o in offers] == logs
print(f"SPI 0x63a5dcfc: {runs()} runs, m<=4 -> clear([tab+16ch], ~{{1,2,3,2,1}}[m]), else 0xfffffffc; nonzero result -> stub(0x63f5eb45, ch, result), r0=0")

# F2 0x63a5dd40(request): 32-byte request submit
REQ = PRIV


def request(ch, mode):
    return bytes([ch, 0xee]) + b"\x5a\x5a" + pack("<I", mode) + bytes(range(8, 0x18)) + pack("<I", 0xc0de0018) + bytes(range(0x1c, 0x20))


status = lambda vm: vm.mem_read(REQ + 1, 1)[0]
for ch, mode in ((2, 0), (0xff, 1), (0, 2), (1, 0xffffffff)):
    stop, offers, calls, vm = spi(0x63a5dd40, (REQ,), {REQ: request(ch, mode)})
    assert stop[0] == SENT and status(vm) == 4 and not offers and not calls
for ch in (0, 1):
    stop, _, _, vm = spi(0x63a5dd40, (REQ,), {REQ: request(ch, 0)})
    assert stop[:2] == (A1E, tab[ch][1]) and status(vm) == 0
    stop, _, _, vm = spi(0x63a5dd40, (REQ,), {REQ: request(ch, 1)})
    assert stop[:4] == (VALLOC, tab[ch][2], STACK + 0x1800 - 0x20 + 4, 0x20) and status(vm) == 0
dirty = {TAB + 16 + 12: pack("<I", 3)}
stop, _, calls, vm = spi(0x63a5dd40, (REQ,), {REQ: request(1, 0), **dirty}, {A1E: const(0)})
req = request(1, 0)
want = req[:1] + b"\0" + req[2:]
assert stop[:2] == (DC74, SLOT + 0x20) and bytes(vm.mem_read(SLOT + 0x20, 0x20)) == want
assert bytes(vm.mem_read(AUX + 4, 4)) == pack("<I", 0xc0de0018) and vm.mem_read(TAB + 28, 4) == b"\0" * 4
stop, _, _, vm = spi(0x63a5dd40, (REQ,), {REQ: request(1, 0)}, {A1E: const(0), DC74: const(0x1234)})
assert stop[0] == SENT and status(vm) == 0x34
for ret, want_status in ((0xfffffc02, 3), (1, 1), (0xfffffc01, 1)):
    stop, _, _, vm = spi(0x63a5dd40, (REQ,), {REQ: request(1, 0), **dirty}, {A1E: const(ret)})
    assert stop[0] == SENT and status(vm) == want_status and vm.mem_read(TAB + 28, 4) == b"\0" * 4
MSG = PRIV + 0x80


def put_msg(vm, args, n):
    vm.mem_write(args[1], pack("<I", MSG))
    return 0


stop, offers, _, vm = spi(0x63a5dd40, (REQ,), {REQ: request(0, 1)}, {VALLOC: const(5)})
assert stop[0] == SENT and status(vm) == 1 and [o[:2] for o in offers] == [(0x63f5eb68, 5)]
for snd, free, logs in ((0, 0, []), (7, 0, [(0x63f5eb82, 7)]), (7, 9, [(0x63f5eb82, 7), (0x63f5eb98, 9)])):
    stop, offers, calls, vm = spi(0x63a5dd40, (REQ,), {REQ: request(0, 1)},
                                  {VALLOC: put_msg, SND: const(snd), FREE: const(free)})
    req = request(0, 1)
    assert stop[0] == SENT and [o[:2] for o in offers] == logs
    assert bytes(vm.mem_read(MSG, 0x20)) == req[:1] + b"\0" + req[2:] and calls[1][:3] == (SND, tab[0][2], MSG)
    assert status(vm) == (1 if snd else 0) and (len(calls) == 3 and calls[2][:3] == (FREE, tab[0][2], MSG)) == bool(snd)
print(f"SPI 0x63a5dd40: {runs()} runs, ch>1 or mode>1 -> status 4; mode 0 -> 0x63d7aa1e([tab+16ch+4]), clears tab+16ch+0xc, result 0 copies 32 bytes to 0x6439f790+32ch, +0x18 to 0x6439f784+4ch, status = low byte of 0x63a5dc74(slot); 0xfffffc02 -> 3, other nonzero -> 1; mode 1 -> valloc/snd/free with reports, status 1 on error")

# F4 0x63a5de84(ch, bits)


def slot(ch, mode, kind, cb=0, byte0=None, byte1=0x42):
    b = bytes([ch if byte0 is None else byte0, byte1]) + b"\0\0" + pack("<II", mode, 0) + pack("<II", 0, kind)
    return {SLOT + 32 * ch: b + pack("<III", 0, 0xc0de0018, cb)}


for ch in (0, 1):
    stop, offers, _, _ = spi(0x63a5de84, (ch, 6), slot(ch, 1, 0))
    assert stop[:3] == (F27C, ch, 6) and not offers
for r27c, rset, logs in ((0, 0, []), (1, 0, []), (0, 0xfffffffb, [(0x63f5ebaf, 1, 0xfffffffb)]),
                         (1, 0xfffffffb, [(0x63f5ebaf, 1, 0xfffffffb)])):
    stop, offers, calls, _ = spi(0x63a5de84, (1, 6), slot(1, 1, 0), {F27C: const(r27c), SET: const(rset)})
    assert stop == (SENT, 0) and calls[1][:3] == (SET, tab[1][0], 6) and [o[:3] for o in offers] == logs
for kind, pre, bits, called, post in ((0, 0, 1, True, 0), (2, 0, 1, False, 1), (2, 1, 2, True, 0),
                                      (2, 2, 2, False, 2), (2, 0, 7, False, 7), (5, 0, 1, True, 0)):
    stop, _, _, vm = spi(0x63a5de84, (1, bits), {**slot(1, 0, kind), TAB + 28: pack("<I", pre)})
    assert (stop[:2] == (A62, SLOT + 0x20)) == called and (stop[0] == SENT) != called
    assert unpack_from("<I", vm.mem_read(TAB + 28, 4))[0] == post
done = {A62: const(0), A48: const(0), A5E: const(0)}
for cb, end in ((0, SENT), (CB | 1, CB)):
    stop, _, calls, _ = spi(0x63a5de84, (1, 1), slot(1, 0, 0, cb), done)
    assert [c[:2] for c in calls] == [(A62, SLOT + 0x20), (A48, SLOT + 0x20), (A5E, tab[1][1])]
    assert stop[0] == end and (end == SENT or stop[1] == 0x42)
print(f"SPI 0x63a5de84: {runs()} runs, slot mode !=0 -> 0x63a5de84 calls 0x635dd27c then set([tab+16ch], bits) whatever its result, nonzero -> stub(0x63f5ebaf, ch, result); mode 0 kind 2 ORs bits into tab+16ch+0xc and continues only at 3; continuation clears it, calls 0x63d7aa62/0x63d7aa48(slot), 0x63d7aa5e([tab+4]) and callback(slot[1])")

# F5 0x63a5df40(arg): task loop, one iteration per run
ARG = PRIV + 0xc0


def msg_for(ch, kind, cb):
    return bytes([ch, 0x42, 0, 0]) + pack("<II", 0, 0) + pack("<II", 0, kind) + pack("<III", 0, 0xc0de0018, cb)


def receive(vm, args, n):
    if n > 1:
        return None                   # stop at the next loop head
    vm.mem_write(args[1], pack("<I", MSG))
    return 0


for ch in (0, 1):
    stop, _, calls, _ = spi(0x63a5df40, (ARG,), {ARG: bytes([ch])})
    assert stop[:4] == (RCV, tab[ch][2], STACK + 0x1800 - 0x28 + 0xc, 0xffffffff) and not calls
stop, _, calls, _ = spi(0x63a5df40, (ARG,), {ARG: b"\1", MSG: msg_for(1, 0, 0)}, {RCV: receive, A1E: const(3), FREE: const(0)})
assert [c[:2] for c in calls] == [(RCV, tab[1][2]), (A1E, tab[1][1]), (FREE, tab[1][2])] and calls[2][2] == MSG
assert stop[0] == RCV
loop = {RCV: receive, A1E: const(0), FREE: const(0), A988: const(0), CLR: const(0)} | done
stop, _, calls, vm = spi(0x63a5df40, (ARG,), {ARG: b"\1", MSG: msg_for(1, 0, 0)}, {**loop, DC74: const(1)})
assert stop[0] == RCV and bytes(vm.mem_read(SLOT + 0x20, 0x20)) == msg_for(1, 0, 0) and calls[-1][:2] == (DC74, SLOT + 0x20)
for kind, wret, cb in ((0, 0, 0), (2, 0, 0), (4, 0xfffffff6, CB | 1), (5, 0, 0), (0xffffffff, 0xfffffff6, 0)):
    stop, offers, calls, vm = spi(0x63a5df40, (ARG,), {ARG: b"\1", MSG: msg_for(1, kind, cb)},
                                  {**loop, DC74: const(0), WAI: const(wret)})
    pat = wait_pat[kind] if kind <= 4 else 3
    wai = [c for c in calls if c[0] == WAI][0]
    assert wai[1:5] == (tab[1][0], pat, 0, STACK + 0x1800 - 0x28 + 8)
    assert [o[:3] for o in offers] == ([(0x63f5ebd2, 1, wret)] if wret else [])
    seq = [c[0] for c in calls]
    assert seq[seq.index(WAI) + 1:] == [A988, CLR, A62, A48, A5E]
    clr = [c for c in calls if c[0] == CLR][0]
    assert clr[1:3] == (tab[1][0], clr_pat[kind] if kind <= 4 else 0xfffffffc)
    assert (stop[0], stop[1] if cb else None) == ((CB, 0) if cb else (RCV, None))
print(f"SPI 0x63a5df40: {runs()} runs, loop receives from [tab+16ch+8], 0x63d7aa1e nonzero frees and loops; zero copies the message to the slot, frees it, 0x63a5dc74(slot) nonzero loops; zero waits ({{1,2,3,2,1}}[kind] or 3), reports a wait error, calls 0x63d7a988, clears through 0x63a5dcfc, 0x63d7aa62/48/5e and callback(0)")

# ---------------------------------------------------------------- ASTRA
G = word(0x645a21e4 + 0x49fc)
assert G == 0x643334e8
LOGGER = 0x6393ff0c                   # common logger entry (accepted stop)
OBJ = PRIV
for sw in (0x00, 0x01, 0x03, 0x05, 0x07, 0xf8, 0xfe, 0xff):
    stop, _, _, vm = run(0x638aa590, (OBJ,), [(0x638aa590, 0x638aa5c4)],
                         rd=[(0x645a21e4 + 0x49fc, 0x645a21e4 + 0x4a00), (G + 0xe6, G + 0xe7)],
                         wr=[(OBJ + 0x580, OBJ + 0x584)], mem={G + 0xe6: bytes([sw]), OBJ + 0x580: pack("<I", 0xa5a5a5a5)},
                         stops=(LOGGER,))
    stored = unpack_from("<I", vm.mem_read(OBJ + 0x580, 4))[0]
    if sw & 1:
        assert stop[:3] == (LOGGER, 0x63f06bc5, (sw & 6) >> 1) and stop[5] == SENT | 1 and stored == (sw & 6) >> 1
    else:
        assert stop == (SENT, OBJ) and stored == 0xa5a5a5a5
print(f"ASTRA 0x638aa590: {runs()} runs, switch bit0 clear -> return, obj+0x580 untouched; set -> obj+0x580 = (switch&6)>>1 and tail call 0x6393ff0c(0x63f06bc5, same value) with the caller's LR")
MEMSET = 0x63ab877c
for sw, pre, ret in ((0x00, 0, None), (0xef, 0, None), (0x10, 0, None), (0xff, 2, None), (0x10, 0, 0), (0xff, 2, 0)):
    stop, _, calls, vm = run(0x6392cfe4, (OBJ, 0x1111), [(0x6392cfe4, 0x6392d01c), (0x6392d2f0, 0x6392d2fc)],
                             rd=[(0x645a21e4 + 0x49fc, 0x645a21e4 + 0x4a00), (G + 0xe6, G + 0xe7)],
                             wr=[(OBJ + 0x63e, OBJ + 0x63f)], mem={G + 0xe6: bytes([sw]), OBJ + 0x63e: bytes([pre])},
                             stops=(LOGGER, MEMSET), returns={LOGGER: const(ret)} if ret is not None else None)
    after = vm.mem_read(OBJ + 0x63e, 1)[0]
    if sw & 0x10 and ret is None:
        assert stop[:2] == (LOGGER, 0x63f19068) and stop[5] == 0x6392d00d and after == pre
    else:
        assert stop[:4] == (MEMSET, STACK + 0x1800 - 0x24 - 0x5c + 0x1c, 0, 0x3c)
        assert after == (1 if sw & 0x10 else pre) and vm.reg_read(UC_ARM_REG_R6) == pre
print(f"ASTRA 0x6392cfe4: {runs()} runs, switch bit4 clear -> memset(sp+0x1c, 0, 0x3c) with obj+0x63e unchanged; set -> 0x6393ff0c(0x63f19068); constructed logger return -> obj+0x63e = 1, entry byte kept in r6")
print("cases", cases)
PYTHON
```

## Receipts

Two runs of the script (saved as a file, SHA-256 `04e617bcb26fb2ca573be177e6c1719838d48052a26d47a70f37dfe9325a5607` for the snippet plus its trailing newline) with the same image exited 0 and produced identical stdout, SHA-256 `2ed9296111a71f92880a084b756487c0a9a6ce839c37b78fbec19ef264847222`:

```text
SPI 0x63a5dcfc: 16 runs, m<=4 -> clear([tab+16ch], ~{1,2,3,2,1}[m]), else 0xfffffffc; nonzero result -> stub(0x63f5eb45, ch, result), r0=0
SPI 0x63a5dd40: 17 runs, ch>1 or mode>1 -> status 4; mode 0 -> 0x63d7aa1e([tab+16ch+4]), clears tab+16ch+0xc, result 0 copies 32 bytes to 0x6439f790+32ch, +0x18 to 0x6439f784+4ch, status = low byte of 0x63a5dc74(slot); 0xfffffc02 -> 3, other nonzero -> 1; mode 1 -> valloc/snd/free with reports, status 1 on error
SPI 0x63a5de84: 14 runs, slot mode !=0 -> 0x63a5de84 calls 0x635dd27c then set([tab+16ch], bits) whatever its result, nonzero -> stub(0x63f5ebaf, ch, result); mode 0 kind 2 ORs bits into tab+16ch+0xc and continues only at 3; continuation clears it, calls 0x63d7aa62/0x63d7aa48(slot), 0x63d7aa5e([tab+4]) and callback(slot[1])
SPI 0x63a5df40: 9 runs, loop receives from [tab+16ch+8], 0x63d7aa1e nonzero frees and loops; zero copies the message to the slot, frees it, 0x63a5dc74(slot) nonzero loops; zero waits ({1,2,3,2,1}[kind] or 3), reports a wait error, calls 0x63d7a988, clears through 0x63a5dcfc, 0x63d7aa62/48/5e and callback(0)
ASTRA 0x638aa590: 8 runs, switch bit0 clear -> return, obj+0x580 untouched; set -> obj+0x580 = (switch&6)>>1 and tail call 0x6393ff0c(0x63f06bc5, same value) with the caller's LR
ASTRA 0x6392cfe4: 6 runs, switch bit4 clear -> memset(sp+0x1c, 0, 0x3c) with obj+0x63e unchanged; set -> 0x6393ff0c(0x63f19068); constructed logger return -> obj+0x63e = 1, entry byte kept in r6
cases 70
```

## Assumptions

- The stub logger 0x63c154f4 is executed as original code; it returns 0 and does not read its arguments in this firmware. Report "offers" are the register arguments at its entry.
- The channel table, pattern tables, slots and the word at 0x645a21e4 + 0x49fc come from the image pages; requests, messages, slot contents, objects, switch bytes and the callback address 0x0d000000 are constructed fixtures.
- The constructed results (r0 values 0, 1, 3, 5, 7, 9, 0xfffffff6, 0xfffffff7, 0xfffffffb, 0xfffffc01, 0xfffffc02, 0x1234 and the buffer pointers) are inputs chosen to drive each branch, not observed firmware results. The two constructed logger returns in the ASTRA gate are labelled the same way.

## Not established

- The bodies and meaning of the SPI callees 0x635dcf4c, 0x635dcf30, 0x635dcf68, 0x635dd43c, 0x635dd27c, 0x635dd4ac, 0x635dd3e8, 0x635dd4c8, 0x635dd490, 0x63d7aa1e, 0x63d7aa62, 0x63d7aa48, 0x63d7aa5e, 0x63d7a988 and 0x63a5dc74, beyond the names in the report texts; what reads the data words at 0x64508e2c and 0x64508ec8 and the wrapper pointers formed near 0x63a5dc0e; which hardware SPI device each channel drives; the meaning of status values 1, 3 and 4 and of the pattern values; behavior when message byte 0 differs from the loop channel.
- The body of 0x6393ff0c, who sets the switch byte at 0x643335ce (G+0xe6), what reads object+0x580 and the rest of 0x6392cfe4 from 0x6392d012.
- No camera behavior was observed.
