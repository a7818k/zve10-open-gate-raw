# E1969 - glee_reg register dump, PNLEVF test dispatcher and SIO request submit

2026-11-29. Offline analysis of the packaged ILCE-6400 2.00 updater. No camera, no USB, no network. Input is the extracted ORIL image `nflasha3/av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Instructions were decoded with capstone from function entries (or from the previous function's return) and executed with Unicorn 2.1.4. The Phase 0 SQLite index (`avcam_map.sqlite`, local build, not committed) was a lead for string sites and call edges. Every address below can be re-decoded with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Three tags that were LOCATED in shards S2F and S2E; [E1915](1915-avcam-2e-2f-tags-and-mmio-audit.md) located glee_reg (string 0x63e9a74f, PIC site 0x63627064). The table follows the E0776 grading: SPEC_READY when the complete observed surface of the tag's code is replayed with bounded Unicorn cases, DECOMPILED when all paths are decompiled and partly replayed or replayed only with constructed boundary results. The standalone replay below runs 42 bounded cases. It loads the original code pages, executes the original logger stub 0x63c154f4 (push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr), stops at listed boundary entries, and asserts that every fetch, read and write stays inside the listed windows.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| glee_reg | Register-dump function 0x63627060..0x636272ea (straight-line, ten reports over 111 shadow bytes) and its only direct caller found, wrapper 0x63c116c0 | 6 | SPEC_READY |
| PNLEVF | Both string sites: test dispatcher 0x63a9ecd8 (all four mode paths) and the header-version check at 0x635d4678 in the ADJ parser 0x635d4628, replayed from the parser entry through TBH index 0xf (command byte 0x10) into the dispatcher | 14 | SPEC_READY |
| SIO | Request-submit function 0x63a5c908 (all three strings): every path decompiled; entry paths replayed up to the first external call; post-call paths replayed with constructed results for five external calls | 22 | DECOMPILED |

## String-site scans

Method for every tag: (a) 4-byte-aligned literal words equal to the string address in 0x635c6000..0x63dd6000, each followed back to the PC-relative LDR (16-bit and LDR.W encodings) that loads it; (b) PIC pairs, i.e. an `ADD Rd, PC` whose nearby literal (within 1,100 bytes) equals the string address minus (ADD address + 4); (c) Phase 0 `string_ref` rows. Caller scans: decode of 32-bit BL, BLX, B.W and B<cond>.W encodings at every halfword of the code region 0x635c6000..0x63dd6000, 4-byte words at any byte alignment equal to the Thumb pointer (absolute and base-relative) in the whole file, the same PIC-pair scan for the Thumb pointer, and Phase 0 `call_edge` rows.

- glee_reg, one string 0x63e9a74f ("[AVIO][glee_reg]GLEE Register:"). One site: LDR r0,[pc,#0x288] at 0x63627060 (literal 0x636272ec = 0x008736e7) and ADD r0,pc at 0x63627064. The PIC scan also reported pairs at 0x6362779c and 0x636277a2; decoded from the Phase 0 function start 0x63627760, their LDRs at 0x6362779a/0x636277a0 read literals 0x636277c0/0x636277c4 and resolve to "Type  : Off" and "Type  : Composite", so they are scanner false positives. Phase 0 has no row for the string.
- PNLEVF, two strings. 0x63f69c69 ("[PNLEVF]sio[ %d ]=%02X "): one literal word at 0x63a9ed30, loaded by LDR r0 at 0x63a9ed0c. 0x63f68ab0 ("[PNLEVF]ADJ BLOCK ERROR"): one literal word at 0x635d4910, loaded by LDR r0 at 0x635d4686. No PIC pair for either.
- SIO, three strings, each with one PIC site in 0x63a5c908: 0x63f5e962 ("[SIO]osal_valloc_msg %08x") at ADD 0x63a5c9a0, 0x63f5e97c ("[SIO] osal_snd_msg %x") at ADD 0x63a5c9e6, 0x63f5e992 ("[SIO] osal_free_msg %x") at ADD 0x63a5ca02. Phase 0 resolved only the first.

## glee_reg

Entry 0x63627060 is preceded by `bx lr` at 0x6362705a and a literal at 0x6362705c. The function forms r4 = 0x6445cf75 (LDR/ADD at 0x63627068/0x63627070) and makes ten calls to the logger stub 0x63c154f4: header 0x63e9a74f (BL at 0x6362706a), the column ruler 0x63e997a4 (0x63627074), a separator 0x63e997d7 (0x6362707c), and seven rows with formats 0x63e9980a, 0x63e9985d, 0x63e998b0, 0x63e99903, 0x63e99956, 0x63e999a9 and 0x63e999fc (rows "00|" through "60|", BLs at 0x636270be, 0x63627100, 0x63627162, 0x636271c4, 0x63627226, 0x63627288, 0x636272e4). Row k passes bytes 16k, 16k+1, 16k+2 in r1-r3 and the remaining bytes as stack words. The last row passes 15 bytes, so the function reads exactly the bytes 0x6445cf75..0x6445cfe3 (offsets 0x00..0x6e). It contains no branch other than the BLs and returns with `pop {r4,pc}` at 0x636272ea; with this firmware's stub r0 is 0 on return. Wrapper 0x63c116c0 calls it (BL at 0x63c116c2), sets r0 to 0 and returns.

Callers: the BL at 0x63c116c2 is the only BL/BLX/B.W/B<cond>.W to 0x63627060 found by the code-region scan, and no literal word or PIC pair forms 0x63627061. The only caller of 0x63c116c0 found the same way is the BL at 0x6362232a in Glee ProcCommand 0x63622100 (E0784), which loads r0 from r0+0x10 (LDR at 0x63622328); the wrapper ignores it. The command-0x29 chain came from the earlier shard note, whose "(E1843)" suffix is the id E1915 had before commit c4dd2bbf renamed it; E1915 does not contain the chain, so it is re-decoded here. LDR at 0x6362210c loads the command word (u32 at r1+0), CMP with 0x39 at 0x6362210e and BHI.W at 0x63622110 bound it, and TBH at 0x63622114 reads entry 0x29 at 0x6362216a = 0x108, which selects 0x63622328 (LDR r0,[r0,#0x10]; BL 0x63c116c0 at 0x6362232a). LDR at 0x6362232e then loads the reply word 0x00018129 from literal 0x636223d4.

Replay: both entries with three shadow contents (the image contents, which are zero; a ramp; all 0xff). Each run returns to the synthetic caller with r0 = 0 and the ten format pointers in order, each row's arguments equal the shadow bytes, the `%02X` count of every row format equals its byte count, the read hook rejects any shadow byte outside 0x00..0x6e, and no write leaves the stack. Domain note: the strings carry the [AVIO] prefix of the Glee audio driver, so this tag belongs with 2E (E0784).

## PNLEVF

Dispatcher entry is 0x63a9ecd8, two instructions before the push at 0x63a9ecdc (Phase 0 indexed 0x63a9ecdc): `mov r3,r2` at 0x63a9ecd8, LDR r2 = 0x644995e1 at 0x63a9ecda. STRB at 0x63a9ece0 stores the low byte of r1 at 0x644995e1 and STRB at 0x63a9ece2 the low byte of the original r2 at 0x644995e2. Then the full 32-bit r0 selects:
- 0 (CBNZ at 0x63a9ece4): tail call B.W at 0x63a9ecee to 0x63a9ebe8 with r0 = 0x644992e8, r1 = 2, r2 = 0x644995e1 and the caller's LR.
- 1 (CMP/BNE at 0x63a9ecf2/0x63a9ecf4): tail call B.W at 0x63a9ecfe to 0x63a9ea9c with r0 = 0x644995ea, r1 = 2, r2 = 0x644995e1.
- 2 (0x63a9ed02/0x63a9ed04): loop 0x63a9ed08..0x63a9ed1a calls the logger stub 128 times with (0x63f69c69, i, byte at 0x6449954e+i) for i = 0..127, then returns (r0 = 0 from the stub).
- any other value: `pop {r4,r5,r7,pc}` at 0x63a9ed1c with r0 unchanged.

The only BL/BLX/B.W/B<cond>.W to 0x63a9ecd8 found by the code-region scan is at 0x635d5134; no literal word or PIC pair forms 0x63a9ecd9. That BL is in the ADJ parser 0x635d4628 (r5 = original r0, the command block). After its stack memsets (BLX to the ARM routine 0x63ab877c), LDRH at 0x635d4678 reads block+0x18 and CMP with 0x302 at 0x635d4682; if unequal, LDR at 0x635d4686 and BL at 0x635d4688 report 0x63f68ab0 through the stub. Both paths continue at 0x635d468c: block+0 = 8, block+1 = 1, block+4 = 0, u32 block+8 = 0, u32 block+0xc = 0, then byte block+0x1a minus 1 indexes the TBH at 0x635d46aa (BHI.W at 0x635d46a6 to 0x635d5c70 above 0x33). Index 0xf reaches 0x635d5128, which reports 0x63f68f6f ("ADJ_CMD_AVBB_PANELEVF_TEST_SIO_SEND", literal 0x635d52c4) and calls 0x63a9ecd8 with block bytes +0x1c, +0x1d, +0x1e (LDRB at 0x635d512e..0x635d5132). Because the caller zero-extends bytes, the parser reaches only modes 0..255.

Scope of the parser replay. The parser reaches the two PNLEVF strings only at the header check (0x63f68ab0) and, through the call in index 0xf, in the dispatcher (0x63f69c69). A pattern scan of 0x635d4628..0x635d5c7e for LDRH and LDRH.W from [r5,#0x18] at every halfword finds only 0x635d4678, so block+0x18 is not read again. Of the other 51 TBH indices, 37 lead to cases that load their own ADJ_CMD_AVBB_PANELEVF_* string (index 0xc, ADJ_CMD_AVBB_PANELEVF_PANELEVF_EVF_OLED_CALDAC, also loads "[PANELEVF] ..." strings of another tag), 9 load no string before the next case starts in a linear decode, and 5 go to the default 0x635d5c70. None of them loads a PNLEVF string (each has one literal load) or branches to 0x63a9ecd8 (code-region branch scan). These cases are other ADJ commands and are not replayed. E0776 has no partial-function precedent, so this grade covers the PNLEVF surface of the parser (header check, common stores at 0x635d468c and index 0xf), not the whole parser.

Replay: seven dispatcher runs (modes 0, 1, 2, 3, 0xff, 0x100, 0xffffffff with full-width r1/r2) check both stored bytes, the boundary arguments and the preserved LR for modes 0 and 1, the 128 offers for mode 2, and the unchanged r0 for the others; writes are confined to 0x644995e1..0x644995e2. Seven parser runs from entry 0x635d4628 (VFP enabled for its `vpush`) use versions 0x0302, 0x0301, 0x0303, 0x0000, 0xffff with command byte 0x10 and two out-of-range command bytes (0x00, 0x35). The version report appears exactly when the version differs from 0x302, the five stores above are identical in all runs, command 0x10 stops at 0x63a9ecd8 with (2, 0x5a, 0xa5) from block+0x1c..+0x1e, and the out-of-range bytes stop at 0x635d5c70.

## SIO

Entry 0x63a5c908 follows `pop {r4,pc}` at 0x63a5c902 and a literal at 0x63a5c904. No BL/BLX/B.W/B<cond>.W, literal word or data word targets it (scans above). The PIC pair LDR/ADD at 0x63a5cb66/0x63a5cb6c forms the Thumb pointer 0x63a5c909 in r2 for the BL at 0x63a5cb6e to 0x635dd490, with r0 = 0x00740017 (literal 0x63a5cb78), r1 = 0x6439f1f8 and r3 = 0. 0x635dd490 is an OSAL service-table thunk of the same shape as 0x635dd3e8: it loads the word at 0x645a21e4 + 0x6914 (LDR/ADD/LDR at 0x635dd492..0x635dd498), then the word at +0x14 (LDR at 0x635dd49a) and the slot word at +0x1ec (LDR.W at 0x635dd49c), and calls it (BLX at 0x635dd4a0); 0x635dd3e8 does the same with slot +0x1d4. What it does with the pointer is not established. The table at 0x63e2fe9c (PIC LDR/ADD 0x63a5c922/0x63a5c926) has five 0x14-byte channel entries; in this image the words +4 are 0x0074007f..0x00740083, +0xc are 0x0074001a..0x0074001e and +0x10 are 1.

Decompiled, r4 = request (64 bytes):
- STRB at 0x63a5c912 clears status byte request+1. Channel byte request+0 above 4 sets status 4 (0x63a5c914..0x63a5c91a, STRB at 0x63a5ca0c).
- Mode u32 request+0x10 == 0: call 0x63d7a52c with the word at table[ch]+4 (LDR at 0x63a5c92c, BL at 0x63a5c92e). Result 0xfffffc02 sets status 3, any other nonzero result status 1. Zero copies the 64-byte request to 0x6439f1fc + 0x40*ch (LDM/STM 0x63a5c94a..0x63a5c962), stores request+0x38 at 0x6439f33c + 4*ch (STR.W at 0x63a5c96e) and calls 0x63a5c8d4 with the slot address (BL at 0x63a5c976).
- Mode 1 and the word at table[ch]+0x10 == 1: call 0x635dd4ac (word at table[ch]+0xc, sp+4, 0x40) at 0x63a5c996. Nonzero result: report (0x63f5e962, result) and status = that word, 1 (STRB at 0x63a5c9a6). Zero: copy the request into the buffer returned at sp+4 (0x63a5c9b0..0x63a5c9ce) and call 0x635dd3e8 (word at table[ch]+0xc, buffer) at 0x63a5c9dc. Nonzero result: report (0x63f5e97c, result), status 1 (STRB at 0x63a5c9f0), call 0x635dd4c8 (word at table[ch]+0xc, buffer) at 0x63a5c9f8, and report (0x63f5e992, result) if that is nonzero.
- Mode 1 with the word at table[ch]+0x10 != 1, or any other mode: status 4.

The report texts name 0x635dd4ac, 0x635dd3e8 and 0x635dd4c8 as osal_valloc_msg, osal_snd_msg and osal_free_msg; their bodies were not replayed. The five-channel table is consistent with the five SIO channels of E0526; which hardware channel each entry drives is not established here.

Replay without constructed results (14 runs): 4 runs (channel 5 and 0xff, mode 2 and 0xffffffff) return with status 4 and no call; 10 runs stop at the first external call: for each channel 0..4, mode 0 stops at 0x63d7a52c with the word at table[ch]+4 and mode 1 stops at 0x635dd4ac with (word at table[ch]+0xc, sp+4, 0x40), status 0. Replay with constructed results (8 runs, channel 3): the boundary sets r0 (and for 0x635dd4ac writes a buffer pointer to [r1]) and returns to LR. A 0x63d7a52c result of 0 gives the slot copy, the word at 0x6439f348 and a stop at 0x63a5c8d4 with the slot address; 0xfffffc02, 1 and 0xfffffc01 give status 3, 1, 1. Allocation error 5 gives one report and status 1. With a buffer, send 0 returns quietly with status 0; send 7 gives the send report, status 1 and a free call; free 9 adds the free report. The buffer then equals the request with status byte 0.

### Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 image and a Python with Unicorn 2.1.4. The script maps only original code pages listed per case, constructed private state, a stack and a return sentinel; it does not modify the image.

```sh
python -I - path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
from sys import argv
import unicorn as u
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3,
    UC_ARM_REG_SP, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_C1_C0_2, UC_ARM_REG_FPEXC,
)

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, SENT, STOP, PRIV = 0x635c6000, 0x10000000, 0x0e000000, 0x0f000000, 0x20000000
LOG = 0x63c154f4                      # four-instruction stub, executed as original code
R = (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3)
cases = 0

def cstr(va):
    o = va - BASE
    return data[o:data.index(b"\0", o)]

def run(entry, regs, code, rd=(), wr=(), mem=None, stops=(), returns=None):
    """Bounded run of original code. Returns (stop, offers, calls, vm)."""
    global cases
    cases += 1
    mem, returns = mem or {}, returns or {}
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.reg_write(UC_ARM_REG_C1_C0_2, vm.reg_read(UC_ARM_REG_C1_C0_2) | (0xf << 20))
    vm.reg_write(UC_ARM_REG_FPEXC, 0x40000000)   # VFP on for the vpush/vpop in 0x635d4628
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
    offers, calls, stop = [], [], []

    def on_code(m, pc, n, _):
        if pc in stops:
            args = tuple(vm.reg_read(r) for r in R)
            if pc in returns:            # constructed boundary result (labelled in the note)
                ret, extra = returns[pc]
                calls.append((pc,) + args[:3])
                if extra:
                    extra(vm, args)
                vm.reg_write(UC_ARM_REG_R0, ret)
                vm.reg_write(UC_ARM_REG_PC, vm.reg_read(UC_ARM_REG_LR))
            else:
                stop.append((pc,) + args + (vm.reg_read(UC_ARM_REG_LR),))
                vm.reg_write(UC_ARM_REG_PC, STOP | 1)
            return
        assert inside(pc, n, code), hex(pc)
        if pc == LOG:
            sp = vm.reg_read(UC_ARM_REG_SP)
            offers.append(tuple(vm.reg_read(r) for r in R)
                          + unpack_from("<13I", bytes(vm.mem_read(sp, 52))))

    def on_read(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, code) or inside(a, n, rd), ("read", hex(a), n)

    def on_write(m, k, a, n, v, _):
        assert inside(a, n, stk) or inside(a, n, wr), ("write", hex(a), n)

    vm.hook_add(u.UC_HOOK_CODE, on_code)
    vm.hook_add(u.UC_HOOK_MEM_READ, on_read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, on_write)
    try:
        vm.emu_start(entry | 1, 0, count=6000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    pc = vm.reg_read(UC_ARM_REG_PC)
    if not stop:
        assert pc == SENT, hex(pc)       # normal return to the synthetic caller
        stop = [(SENT, vm.reg_read(UC_ARM_REG_R0))]
    else:
        assert pc == STOP
    return stop[0], offers, calls, vm

# ---- glee_reg: wrapper 0x63c116c0 -> dump 0x63627060 (111 shadow bytes, 10 reports) ----
SHADOW = 0x6445cf75
FMTS = (0x63e9a74f, 0x63e997a4, 0x63e997d7, 0x63e9980a, 0x63e9985d,
        0x63e998b0, 0x63e99903, 0x63e99956, 0x63e999a9, 0x63e999fc)
code = [(0x63c116c0, 0x63c116ca), (0x63627060, 0x63627318), (LOG, LOG + 8)]
for entry in (0x63627060, 0x63c116c0):
    for pattern in (None, bytes((i * 37 + 11) & 0xff for i in range(0x6f)), b"\xff" * 0x6f):
        mem = {SHADOW: pattern} if pattern else {}
        shadow = pattern or data[SHADOW - BASE:SHADOW - BASE + 0x6f]
        stop, offers, _, _ = run(entry, (0x11111111, 0x22222222, 0x33333333), code,
                                 rd=[(SHADOW, SHADOW + 0x6f)], mem=mem)
        assert stop == (SENT, 0) and [o[0] for o in offers] == list(FMTS)
        for row in range(7):
            vals = shadow[16 * row:16 * row + 16]
            assert cstr(FMTS[3 + row]).count(b"%02X") == len(vals)
            assert offers[3 + row][1:1 + len(vals)] == tuple(vals)
print("glee_reg: 6 runs, 10 reports in order, rows 00..60 carry shadow bytes 0x00..0x6e, r0=0")

# ---- PNLEVF: dispatcher 0x63a9ecd8 ----
code = [(0x63a9ecd8, 0x63a9ed34), (LOG, LOG + 8)]
BUF, SEL = 0x6449954e, 0x644995e1
buf = bytes((0x80 - i) ^ 0x3c for i in range(0x80))
for mode, a1, a2 in ((0, 0x123456ab, 0xffffffcd), (1, 0x7f, 0x80), (2, 0x11, 0x22),
                     (3, 1, 2), (0xff, 3, 4), (0x100, 5, 6), (0xffffffff, 7, 8)):
    stop, offers, _, vm = run(0x63a9ecd8, (mode, a1, a2), code, rd=[(BUF, BUF + 0x80)],
                              wr=[(SEL, SEL + 2)], mem={BUF: buf, SEL: b"\xcc\xcc"},
                              stops={0x63a9ebe8, 0x63a9ea9c})
    assert bytes(vm.mem_read(SEL, 2)) == bytes((a1 & 0xff, a2 & 0xff))
    if mode == 0:
        assert stop == (0x63a9ebe8, 0x644992e8, 2, SEL, a2, SENT | 1) and not offers
    elif mode == 1:
        assert stop == (0x63a9ea9c, 0x644995ea, 2, SEL, a2, SENT | 1) and not offers
    elif mode == 2:
        assert stop == (SENT, 0) and [o[:3] for o in offers] == [(0x63f69c69, i, buf[i]) for i in range(0x80)]
    else:
        assert stop == (SENT, mode) and not offers
print("PNLEVF dispatcher: 7 runs, modes 0/1 tail-call with (0x644992e8|0x644995ea, 2, 0x644995e1), mode 2 passes 128 bytes to the stub logger, others return")

# ---- PNLEVF: ADJ parser 0x635d4628 header check and command 0xf ----
code = [(0x635d4628, 0x635d4716), (0x635d5128, 0x635d5138), (0x63ab877c, 0x63ab88a0), (LOG, LOG + 8)]
lits = [(0x635d4910, 0x635d4914), (0x635d52c4, 0x635d52c8)]
BLK = PRIV
for version, cmd in ((0x0302, 0x10), (0x0301, 0x10), (0x0303, 0x10), (0x0000, 0x10),
                     (0xffff, 0x10), (0x0302, 0x00), (0x0301, 0x35)):
    blk = bytearray(b"\xcc" * 0x40)
    blk[0x18:0x1a] = pack("<H", version)
    blk[0x1a], blk[0x1c:0x1f] = cmd, b"\x02\x5a\xa5"
    stop, offers, _, vm = run(0x635d4628, (BLK,), code, rd=lits + [(BLK, BLK + 0x40)],
                              wr=[(BLK, BLK + 2), (BLK + 4, BLK + 5), (BLK + 8, BLK + 0x10)],
                              mem={BLK: bytes(blk)}, stops={0x63a9ecd8, 0x635d5c70})
    out = bytes(vm.mem_read(BLK, 0x10))
    assert out[:2] == b"\x08\x01" and out[4] == 0 and out[8:16] == bytes(8)
    err = [(0x63f68ab0,)] if version != 0x0302 else []
    if cmd == 0x10:
        assert stop[:4] == (0x63a9ecd8, 2, 0x5a, 0xa5)
        assert [o[:1] for o in offers] == err + [(0x63f68f6f,)]
    else:
        assert stop[0] == 0x635d5c70 and [o[:1] for o in offers] == err
print("PNLEVF ADJ: 7 runs, version != 0x302 adds one report and continues; command 0xf calls 0x63a9ecd8(+0x1c,+0x1d,+0x1e)")

# ---- SIO: request submit 0x63a5c908 ----
code = [(0x63a5c908, 0x63a5ca34), (LOG, LOG + 8)]
TAB, SLOT, AUX, MSG = 0x63e2fe9c, 0x6439f1fc, 0x6439f33c, PRIV + 0x1000
F7A52C, SUBMIT, VALLOC, SND, FREE = 0x63d7a52c, 0x63a5c8d4, 0x635dd4ac, 0x635dd3e8, 0x635dd4c8
tab = [unpack_from("<5I", data, TAB - BASE + 0x14 * ch) for ch in range(5)]

def sio(ch, mode, returns=None):
    req = bytearray(bytes((7 * i + 1) & 0xff for i in range(0x40)))
    req[0], req[1] = ch, 0xee
    req[0x10:0x14] = pack("<I", mode)
    req[0x38:0x3c] = pack("<I", 0x5555aaaa)
    return run(0x63a5c908, (PRIV,), code, rd=[(TAB, TAB + 0x64), (PRIV, PRIV + 0x40)],
               wr=[(PRIV + 1, PRIV + 2), (SLOT, SLOT + 0x140), (AUX, AUX + 0x14), (MSG, MSG + 0x40)],
               mem={PRIV: bytes(req), MSG: bytes(0x40)},
               stops={F7A52C, SUBMIT, VALLOC, SND, FREE}, returns=returns), bytes(req[:1]) + b"\0" + bytes(req[2:])

status = lambda vm: vm.mem_read(PRIV + 1, 1)[0]
for ch, mode in ((5, 0), (0xff, 1), (3, 2), (3, 0xffffffff)):
    (stop, offers, calls, vm), _ = sio(ch, mode)
    assert stop[0] == SENT and status(vm) == 4 and not offers and not calls
for ch in range(5):
    (stop, _, _, vm), _ = sio(ch, 0)
    assert stop[:2] == (F7A52C, tab[ch][1]) and status(vm) == 0
    (stop, _, _, vm), _ = sio(ch, 1)
    assert stop[:4] == (VALLOC, tab[ch][3], STACK + 0x1800 - 0x20 + 4, 0x40) and status(vm) == 0
print("SIO entry: 14 runs, 4 with channel>4 or mode>1 -> status 4 and no call; 10 stop at the first call: mode 0 at 0x63d7a52c([tab+4]), mode 1 at 0x635dd4ac([tab+0xc], sp+4, 0x40)")

# constructed boundary results (each is a stated assumption, not firmware behavior)
(stop, _, calls, vm), req = sio(3, 0, {F7A52C: (0, None)})
assert len(calls) == 1 and calls[0][:2] == (F7A52C, tab[3][1])
assert stop[:2] == (SUBMIT, SLOT + 3 * 0x40) and status(vm) == 0
assert bytes(vm.mem_read(SLOT + 0xc0, 0x40)) == req and bytes(vm.mem_read(AUX + 12, 4)) == pack("<I", 0x5555aaaa)
for ret, want in ((0xfffffc02, 3), (1, 1), (0xfffffc01, 1)):
    (stop, _, _, vm), _ = sio(3, 0, {F7A52C: (ret, None)})
    assert stop[0] == SENT and status(vm) == want
put_msg = lambda vm, args: vm.mem_write(args[1], pack("<I", MSG))
(stop, offers, _, vm), _ = sio(3, 1, {VALLOC: (5, None)})
assert stop[0] == SENT and status(vm) == 1 and [o[:2] for o in offers] == [(0x63f5e962, 5)]
for snd, free, logs, freed in ((0, 0, [], False), (7, 0, [(0x63f5e97c, 7)], True),
                               (7, 9, [(0x63f5e97c, 7), (0x63f5e992, 9)], True)):
    (stop, offers, calls, vm), req = sio(3, 1, {VALLOC: (0, put_msg), SND: (snd, None), FREE: (free, None)})
    assert stop[0] == SENT and [o[:2] for o in offers] == logs and bytes(vm.mem_read(MSG, 0x40)) == req
    assert calls[1] == (SND, tab[3][3], MSG, calls[1][3]) and status(vm) == (1 if snd else 0)
    assert (len(calls) == 3 and calls[2][:3] == (FREE, tab[3][3], MSG)) == freed
print("SIO constructed results: 8 runs, 0x63d7a52c result 0 copies 64 bytes to slot+0x40*ch and word +0x38 to 0x6439f33c+4*ch; 0xfffffc02 -> 3, other nonzero -> 1; valloc/snd/free errors report and set status 1")
print("cases", cases)
PYTHON
```

## Receipts

Two runs of the script (saved as a file, SHA-256 `0cb8dda3386ac305e8815e4040bf6da5624cb754043fba2dec3a52af1e957b69` for the snippet plus its trailing newline) with the same image exited 0 and produced identical stdout, SHA-256 `b015cfa1c07363a50c7985853c4baf7b5b6cfc2c5043492daad979ae7be6bc35`:

```text
glee_reg: 6 runs, 10 reports in order, rows 00..60 carry shadow bytes 0x00..0x6e, r0=0
PNLEVF dispatcher: 7 runs, modes 0/1 tail-call with (0x644992e8|0x644995ea, 2, 0x644995e1), mode 2 passes 128 bytes to the stub logger, others return
PNLEVF ADJ: 7 runs, version != 0x302 adds one report and continues; command 0xf calls 0x63a9ecd8(+0x1c,+0x1d,+0x1e)
SIO entry: 14 runs, 4 with channel>4 or mode>1 -> status 4 and no call; 10 stop at the first call: mode 0 at 0x63d7a52c([tab+4]), mode 1 at 0x635dd4ac([tab+0xc], sp+4, 0x40)
SIO constructed results: 8 runs, 0x63d7a52c result 0 copies 64 bytes to slot+0x40*ch and word +0x38 to 0x6439f33c+4*ch; 0xfffffc02 -> 3, other nonzero -> 1; valloc/snd/free errors report and set status 1
cases 42
```

## Assumptions

- The logger stub 0x63c154f4 is executed as original code; it returns 0 and does not read its arguments in this firmware. Report "offers" are the register and stack arguments at its entry.
- Shadow bytes, the PNLEVF dump buffer, ADJ command blocks and SIO requests are constructed fixtures. The image contents of 0x6445cf75..0x6445cfe3 and 0x6449954e..0x644995cd are zero.
- The SIO constructed results (r0 values 0, 1, 5, 7, 9, 0xfffffc01, 0xfffffc02 and the buffer pointer) are inputs chosen to drive each branch, not observed firmware results.
- The ADJ parser runs only from its entry to the TBH dispatch and the call in index 0xf; the VFP enable (CPACR and FPEXC) is an emulator setting.

## Not established

- When and by whom Glee command 0x29 is issued, and whether the shadow at 0x6445cf75 mirrors hardware registers or is a software copy.
- What the PNLEVF tail callees 0x63a9ebe8 and 0x63a9ea9c do (they fill a descriptor at 0x643a8ca8 and call 0x63a9c6dc and 0x63a9c794 with r0 = 0x00740017, the same value passed with 0x63a5c909 to 0x635dd490; whether those calls reach 0x63a5c908 is not established), the rest of the ADJ parser, and who sends the ADJ command with byte 0x10 (index 0xf).
- The bodies of 0x63d7a52c, 0x63a5c8d4, 0x635dd4ac, 0x635dd3e8, 0x635dd4c8 and 0x635dd490; the run-time caller of 0x63a5c908; the meaning of the status values 1, 3 and 4 beyond the branch that sets them.
- The six SPI strings near 0x63a5ad1e..0x63a5dffe (tag SPI) were not analysed.
- No camera behavior was observed.
