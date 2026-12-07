# E2734: cmdexe dispatcher "Not Support" cases for three ddl_jpeg tags

- **ID:** E2734
- **Date:** 2026-11-29
- **Claim:** Bounded Unicorn replays run the complete observed code of three LOCATED shard 9R tags as original code: `ddl_jpeg_estimation`, `ddl_jpeg_encode_syncFirst` and `ddl_jpeg_encode_sync`. Each tag has one format string, and its only use found by the scans below is one case of the 11-entry TBB switch in dispatcher `0x639f6108`. The dispatcher converts the words at r1+4, r1+8 and r1+0xc with the base-10 conversion wrapper `0x63ab662c`. Selector values 3, 7 and 8 pass the tag's format and the third converted value to the stub log helper `0x63c154f4`, and the dispatcher returns 0. Every instruction on these paths runs as original code: the conversion, its divide and overflow helpers and the stub log helper. No callee return is synthesized. 73 cases pass. The three tags move from LOCATED to SPEC_READY.
- **Status:** verified offline (static disassembly and Unicorn replay; no camera, no QEMU)
- **Input:** extracted ILCE-6400 2.00 `av-cam.bin`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, flat ORIL image at base `0x635c6000`. The Phase 0 SQLite map (`function` table) served as a lead for function extents.
- **Tools:** capstone Thumb disassembly; Unicorn 2.1.4 under Python 3.14.5.

## Provenance

The LOCATED notes on main give the dispatcher, the TBB table and the three strings. `ddl_jpeg_encode_syncFirst` was located by shard-note commit d21380d1 and is listed by [E1929](1929-avcam-9r-jpeg-ddl-dda-tags.md) (row `0x639f6108`, site `0x639f6170`). `ddl_jpeg_estimation` and `ddl_jpeg_encode_sync` were located by shard-note commits without an evidence record (963e619a and 9f4e3432). The encode_syncFirst and decode_sync notes also end in "E1920". That is the pre-renumbering id of E1929: commit 2d4b7b89 "(E1920)" added the file as `docs/evidence/1920-avcam-9r-jpeg-ddl-dda-tags.md`, now `1929-avcam-9r-jpeg-ddl-dda-tags.md`. The current E1920 file is about color-patch geometry and does not mention these tags. The LOCATED notes of `ddl_jpeg_estimation` and `ddl_jpeg_encode_syncFirst` on main also carry a correction from PR #402 (commit 8e667aba) that names the table registration; the updated notes keep that text.

Each function below was re-decoded with capstone from its first instruction: `0x639f6108`, `0x63ab662c`, `0x63abb06c`, `0x63ab6814` and `0x63c154f4`. Every PC-relative address was recomputed from its literal word. The grading follows [E0776](0776-avcam-display-sample-and-raw-geometry.md). Its EVF row is SPEC_READY with the same stub log helper `0x63c154f4` executed as original code, and E0776 states "No logger return or external callback is synthesized".

The replay maps only the image pages that hold the listed code and data windows, read/execute only. It also maps a private stack, a read-only argument page, a return sentinel and a private writable copy of the image page holding `0x644d30f4`. Execution may only fetch from the code windows. Any write outside the stack and that page faults, and the page may differ from the image only in the word `0x644d30f4`. Each case has a 4000-instruction ceiling. It must stop exactly once: at the return sentinel or at one of the eight other switch callees. Each case runs twice. The first run has a code hook that checks the fetch windows and records the log-helper arguments. The second run has no code or memory hook, and it must give the same stop, r4-r11 and word `0x644d30f4`. In that second run, the slot where the stub's PUSH {r0-r3} stores r0 and r1 must hold the same format and value. Reads are bounded by page mapping, not by a read hook. In a trial run with a UC_HOOK_MEM_READ hook installed, Unicorn 2.1.4 left the IT state set after LDRBEQ at `0x63abb0c8` (CPSR 0x600009f3 at `0x63abb0cc`), and input "+3" took the minus-sign path. Without that hook, the same input converts to 3. The trial measured an emulator artifact, not the firmware.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| ddl_jpeg_estimation | Dispatcher `0x639f6108` entry, three conversions, bound check, TBB entry 3 (`0x639f6150`), log of `0x63f587d6` through `0x63c154f4` with r1 = third value, return 0 | 21 + 18 shared | SPEC_READY |
| ddl_jpeg_encode_syncFirst | Same, TBB entry 7 (`0x639f616e`), format `0x63f587f8` | 17 + 18 shared | SPEC_READY |
| ddl_jpeg_encode_sync | Same, TBB entry 8 (`0x639f6178`), format `0x63f58820` | 17 + 18 shared | SPEC_READY |

The 18 shared cases are 8 selector values outside 0..10 and 10 selectors that reach the other table entries. Entries 0, 1, 2, 4, 5, 6, 9 and 10 call other functions (entry 9 calls `0x639f6060` before it logs the `ddl_jpeg_decode_sync` string). They are not code of these three tags, so they are replayed only up to the callee entry.

## Dispatcher 0x639f6108

The pointer word `0x639f6109` (the Thumb entry) is the third word of a three-word entry in a table: `0x64556078` = `0x63f58abf` "cmdexe", `0x6455607c` = `0x63f58ac6` "Command Exec", `0x64556080` = `0x639f6109`. The neighboring entries have the same layout: "trotate" with handler `0x639f6295` at `0x6455608c`, and "other" / "conv_u4d82float" with handler `0x63d67db1` at `0x64556074`. The table is registered through `0x63633a90`: decoded from `0x639f62a8` (after POP at `0x639f62a0`, a NOP and the pool at `0x639f62a4`), LDR r0 at `0x639f62a8` (literal `0x639f62b4` = 0x005625f1) and ADD r0,pc at `0x639f62ac` give `0x63f588a1` "jpeg", LDR r1 at `0x639f62aa` (literal `0x639f62b8` = 0x00b5fcb2) and ADD r1,pc at `0x639f62ae` give the table base `0x64555f64`, and B.W `0x63633a90` at `0x639f62b0` passes both. The table has 40 rows `0x64555f64..0x64556143` and a zero row at `0x64556144`; "cmdexe" is row 23. How a table registered through `0x63633a90` is dispatched was not examined. Row 27 of the same table, "testimation" at `0x645560a8`, has help text `0x63f58b44` "ddl_jpeg_estimation on JpegTsk" (data word at `0x645560ac`) and handler word `0x639f6259`; that string is not the bracketed tag format, and the row is a separate command whose code is not examined here.

PUSH {r4,r5,r6,lr} at `0x639f6108`, MOV r5,r1 at `0x639f610a`. Entry r0 is not read: LDR r0,[r1,#4] at `0x639f610c` overwrites it. BL `0x63ab662c` at `0x639f610e`, MOV r6,r0 at `0x639f6112`. LDR r0,[r5,#8] at `0x639f6114`, BL at `0x639f6116`, MOV r4,r0 at `0x639f611a`. LDR r0,[r5,#0xc] at `0x639f611c`, BL at `0x639f611e`, MOV r1,r0 at `0x639f6122`. CMP r6,#0xa at `0x639f6124` and BHI `0x639f6190` at `0x639f6126` send every unsigned value above 10 to the return. TBB [pc,r6] at `0x639f6128` reads the byte table at `0x639f612c` (06 0a 0e 12 15 19 1d 21 26 29 2f). The resulting targets are `0x639f6138`, `0x639f6140`, `0x639f6148`, `0x639f6150`, `0x639f6156`, `0x639f615e`, `0x639f6166`, `0x639f616e`, `0x639f6178`, `0x639f617e` and `0x639f618a`.

- Entry 3, `ddl_jpeg_estimation`: LDR r0,[pc,#0x40] at `0x639f6150` reads pool `0x639f6194` (0x00562680). ADD r0,pc at `0x639f6152` gives `0x63f587d6` "[ddl_jpeg_estimation] Not Support". B `0x639f6172` at `0x639f6154`.
- Entry 7, `ddl_jpeg_encode_syncFirst`: LDR r0,[pc,#0x28] at `0x639f616e` reads pool `0x639f6198` (0x00562684). ADD r0,pc at `0x639f6170` gives `0x63f587f8` "[ddl_jpeg_encode_syncFirst] Not Support". Execution falls through to `0x639f6172`.
- Entry 8, `ddl_jpeg_encode_sync`: LDR r0,[pc,#0x20] at `0x639f6178` reads pool `0x639f619c` (0x005626a2). ADD r0,pc at `0x639f617a` gives `0x63f58820` "[ddl_jpeg_encode_sync] Not Support". B `0x639f6172` at `0x639f617c`.
- Shared tail: BL `0x63c154f4` at `0x639f6172` with r1 still equal to the third converted value. B `0x639f6190` at `0x639f6176`, MOVS r0,#0 at `0x639f6190`, POP {r4,r5,r6,pc} at `0x639f6192`. The log helper's result is discarded.

The stub log helper `0x63c154f4` is PUSH {r0-r3}; MOVS r0,#0; ADD sp,#0x10; BX lr (`0x63c154f4`..`0x63c154fa`). It runs as original code in every logging case. It writes the four argument registers below the stack pointer and returns 0.

## Conversion 0x63ab662c

The wrapper sets r1 = 0 (MOVS at `0x63ab662e`) and r2 = 10 (MOVS at `0x63ab6632`) and tail-branches by B.W at `0x63ab6638` to `0x63abb06c`. The body sets r3 = -1 (MOV.W at `0x63abb076`). CMP r0,#0 at `0x63abb07e` and BEQ.W at `0x63abb080` return -1 for a null pointer (MOV r0,r3 at `0x63abb1aa`). Otherwise it loads the pointer word `0x6455e590` (MOVW/MOVT sb at `0x63abb09e`/`0x63abb0a4`, LDR.W r5,[sb] at `0x63abb0a8`). The image value of that word is `0x63e39710`. Leading bytes are skipped while bit 3 of their table entry is set (LDRB.W at `0x63abb0b4`, ANDS #8 at `0x63abb0b8`). A '-' (CMP at `0x63abb0be`) or '+' (CMP at `0x63abb0c4`, IT EQ / LDRBEQ at `0x63abb0c6`/`0x63abb0c8`) sign follows. Two divisions compute the limits: BL `0x635da034` and BL `0x635d9da0` at `0x63abb104`/`0x63abb112` for the minus-sign path, and at `0x63abb210`/`0x63abb220` for the other path. They run as original code in the Phase 0 extent `0x635d9d88`..`0x635da038` and its continuation to `0x635da04c`.

Observed results: space and tab are skipped; digits are read up to the first other byte ("3x", "7 1" and "8.5" give 3, 7 and 8); "+07", "003" and "08" give 7, 3 and 8; "abc" and "" give 0. A value beyond the signed 32-bit range calls `0x63ab6814` (BL at `0x63abb1e6` or `0x63abb1f8`). The call stores 0x22 through the returned pointer (STR at `0x63abb1f4` or `0x63abb206`) and clamps the result to 0x80000000 (MOV.W at `0x63abb1f0`) or 0x7fffffff (MVN at `0x63abb202`). `0x63ab6814` loads the word `0x643a98f4` (MOVW/MOVT at `0x63ab6814`/`0x63ab6818`, LDR at `0x63ab6820`). When the word is 0, CBNZ at `0x63ab6822` falls through and the helper returns `0x644d30f4` (MOVW/MOVT at `0x63ab6824`/`0x63ab6828`, BX lr at `0x63ab6830`). Otherwise it branches by B.W at `0x63ab6836` to `0x63abb6b0`. The image holds 0 at `0x643a98f4`, and the replay uses that value.

## Reference scans

For each of the three strings, a whole-image scan checked every byte address inside the string (terminator included):

- Data words: no 32-bit word at any 4-byte-aligned offset equals such an address.
- MOVT: no Thumb-2 MOVT encoding at any halfword offset has immediate 0x63f5, so no MOVW/MOVT pair builds these addresses.
- PIC pairs: the scan paired each aligned literal word with an ADD Rd,pc whose result falls inside the string. It also required an LDR Rd,[pc] (16-bit or LDR.W) of that literal for the same Rd within the 128 bytes before the ADD. All hits lie in `0x639f6150`..`0x639f6186` of this dispatcher. The pairs that resolve a string start are only `0x639f6150`/`0x639f6152`, `0x639f616e`/`0x639f6170` and `0x639f6178`/`0x639f617a`. Each other hit pairs an ADD with an earlier LDR, and it resolves inside a string, not at its start. On the decoded path, a nearer LDR r0 (at `0x639f616e`, `0x639f6178` or `0x639f6184`) replaces r0 before that ADD.

No other code or data reference to the three strings was found by these scans.

## Cases

- Tag selectors (52): "3", " 3", "+3", "003", "3x", "7", "\t7", "+07", "7 1", "8", "  8", "08" and "8.5". Each selector runs with the third string "0", "-5" or "123456", or with a null third pointer. The second string is "42". Each case logs only the tag's format, with r1 = 0, 0xfffffffb, 0x1e240 or 0xffffffff. It returns 0 to the caller with SP and r4-r11 restored and the word `0x644d30f4` still 0.
- Out of range (6): "11", "255", "-1", "-10", "2147483647" and a null selector pointer (value 0xffffffff). Each returns 0 with no log call and no callee.
- Other entries (10): "0", "abc" and "" stop at `0x639f5bd0`. "1", "2", "4", "5", "6", "9" and "10" stop at `0x639f5c9c`, `0x639f5ab4`, `0x639f5930`, `0x639f5fd0`, `0x639f57ec`, `0x639f6060` and `0x639f5f28`. In each case r0 equals the second converted value, and there is no log call.
- Overflow (5): selector 3, 7 or 8 with third strings "99999999999", "-99999999999" and "2147483648" logs the tag's format with r1 = 0x7fffffff, 0x80000000 and 0x7fffffff. The selectors "99999999999" and "-2147483649" clamp to 0x7fffffff and 0x80000000 and return without a log. All five store 0x22 at `0x644d30f4`.

## Standalone verification

From the checkout root, run the snippet with a Python that has Unicorn 2.1.4 and pass the path of the locally extracted `av-cam.bin`. It checks the image length and SHA-256 first. Then it runs the 73 cases, each twice, and prints 35 lines: one per tag selector, one per other case and a final line.

```sh
python -I - /path/to/av-cam.bin <<'PYTHON'
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack
from sys import argv
import unicorn as u
from unicorn import arm_const as a

data = Path(argv[1]).read_bytes()
assert len(data) == 16674456
assert sha256(data).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, STACK, ARGS, SENT = 0x635c6000, 0x10000000, 0x20000000, 0x30000000
R = [getattr(a, "UC_ARM_REG_R%d" % i) for i in range(13)]
SAVED = [0x5a5a0000 | i for i in range(4, 12)]          # r4..r11 at entry
KEPT = SAVED + [0]   # r4..r11 restored, word at 0x644d30f4 still 0
CODE = [(0x639f6108, 0x639f6194),   # dispatcher 0x639f6108
        (0x63ab662c, 0x63ab663c),   # conversion wrapper 0x63ab662c
        (0x63abb06c, 0x63abb2d4),   # conversion body 0x63abb06c (Phase 0 extent)
        (0x635d9d88, 0x635da050),   # divide helper reached by BL at 0x63abb104
        (0x63c154f4, 0x63c154fc),   # stub log helper 0x63c154f4
        (0x63ab6814, 0x63ab6832)]   # overflow helper (BL 0x63abb1e6, 0x63abb1f8), zero-word branch
DATA = [(0x639f6194, 0x639f61a4),   # literal pool of the dispatcher
        (0x6455e590, 0x6455e594),   # pointer word read at 0x63abb0a8
        (0x63e39710, 0x63e39811),   # byte table that word points to (image value)
        (0x643a98f4, 0x643a98f8)]   # word tested at 0x63ab6820 (image value 0)
ERRNO = 0x644d30f4                  # address 0x63ab6814 returns when that word is 0
CALLEES = {0: 0x639f5bd0, 1: 0x639f5c9c, 2: 0x639f5ab4, 4: 0x639f5930,
           5: 0x639f5fd0, 6: 0x639f57ec, 9: 0x639f6060, 10: 0x639f5f28}
FORMATS = {3: 0x63f587d6, 7: 0x63f587f8, 8: 0x63f58820}
TEXT = {f: data[f - BASE:data.index(b"\0", f - BASE)].decode() for f in FORMATS.values()}

PAGES = sorted({p for s, e in CODE + DATA for p in range(s & ~0xfff, e, 0x1000)})

def run(sel, second, third, observe):
    # observe=True adds a code hook (fetch windows, logger arguments at entry);
    # observe=False runs hook-free except for the fault hook and returns the two
    # words at the slot where the stub's PUSH {r0-r3} at 0x63c154f4 stores r0, r1.
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in PAGES:   # only pages holding the listed windows; read/execute only
        vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    page = ERRNO & ~0xfff             # private writable copy of the image page
    vm.mem_map(page, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(page, data[page - BASE:page - BASE + 0x1000])
    vm.mem_map(STACK, 0x1000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(STACK, b"\xa5" * 0x1000)
    vm.mem_map(ARGS, 0x1000, u.UC_PROT_READ)
    ptrs = [0]
    for i, s in enumerate((sel, second, third)):
        if s is None:
            ptrs.append(0)
        else:
            vm.mem_write(ARGS + 0x100 * (i + 1), s + b"\0")
            ptrs.append(ARGS + 0x100 * (i + 1))
    vm.mem_write(ARGS, pack("<4I", *ptrs))
    for reg, val in zip(R[4:12], SAVED):
        vm.reg_write(reg, val)
    vm.reg_write(R[0], 4)
    vm.reg_write(R[1], ARGS)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 0x800)
    vm.reg_write(a.UC_ARM_REG_LR, SENT | 1)
    logs, stops = [], []

    def code(m, pc, n, _):
        if pc == 0x639f6060:
            return
        assert any(s <= pc and pc + n <= e for s, e in CODE), hex(pc)
        if pc == 0x63c154f4:
            logs.append((vm.reg_read(R[0]), vm.reg_read(R[1])))

    def stop(m, kind, addr, n, value, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr in [SENT] + list(CALLEES.values()), (kind, hex(addr))
        stops.append((addr, vm.reg_read(R[0]), vm.reg_read(a.UC_ARM_REG_SP)))
        return False

    if observe:
        vm.hook_add(u.UC_HOOK_CODE, code)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, stop)
    try:
        # callee 0x639f6060 lies in a mapped page, so it is a stop address
        vm.emu_start(0x639f6108 | 1, 0x639f6060, count=4000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED, err
    if vm.reg_read(a.UC_ARM_REG_PC) == 0x639f6060:
        stops.append((0x639f6060, vm.reg_read(R[0]), vm.reg_read(a.UC_ARM_REG_SP)))
    assert len(stops) == 1, stops
    regs = [vm.reg_read(r) for r in R[4:12]]
    after = bytes(vm.mem_read(page, 0x1000))
    original = data[page - BASE:page - BASE + 0x1000]
    off = ERRNO - page
    assert after[:off] + after[off + 4:] == original[:off] + original[off + 4:]
    regs.append(unpack("<I", after[off:off + 4])[0])   # word at ERRNO
    pushed = unpack("<4I", vm.mem_read(STACK + 0x800 - 0x20, 16))
    return stops[0], (logs if observe else pushed[:2]), regs

def both(sel, second, third):
    first = run(sel, second, third, True)
    stop, pushed, regs = run(sel, second, third, False)
    assert (stop, regs) == (first[0], first[2]), sel
    # hook-free run: the stub's PUSH {r0-r3} slot holds the same format and r1,
    # and no tag format is found there when the observed run saw no log call
    assert pushed == first[1][0] if first[1] else pushed[0] not in FORMATS.values(), sel
    return first

def conv(s):   # expected base-10 value of a test string as a 32-bit word
    if s is None:
        return 0xffffffff
    t = s.lstrip(b" \t")
    sign, t = (-1, t[1:]) if t[:1] == b"-" else (1, t[1:] if t[:1] == b"+" else t)
    digits = b""
    for c in t:
        if not 48 <= c <= 57:
            break
        digits += bytes([c])
    return (sign * int(digits or b"0")) & 0xffffffff

cases = 0
# 1. the three tag selectors: format to the stub log helper, r1 = third value, return 0
for sel in (b"3", b" 3", b"+3", b"003", b"3x", b"7", b"\t7", b"+07", b"7 1",
            b"8", b"  8", b"08", b"8.5"):
    for third in (b"0", b"-5", b"123456", None):
        (pc, r0, sp), logs, regs = both(sel, b"42", third)
        f = FORMATS[conv(sel)]
        assert (pc, r0, sp) == (SENT, 0, STACK + 0x800) and regs == KEPT
        assert logs == [(f, conv(third))], logs
        cases += 1
    print("selector %-7r -> log %#x %r, r1 = third value, return 0" % (sel.decode(), f, TEXT[f]))
# 2. selectors above 10 as unsigned (BHI at 0x639f6126): return 0, no log, no callee
for sel in (b"11", b"255", b"-1", b"-10", b"2147483647", None):
    (pc, r0, sp), logs, regs = both(sel, b"42", b"6")
    assert (pc, r0, sp, logs) == (SENT, 0, STACK + 0x800, []) and regs == KEPT
    cases += 1
    print("selector %-12r -> %#010x > 10: return 0, no log" % (sel and sel.decode(), conv(sel)))
# 3. the other eight table entries stop at their callee with r0 = second value (out of scope)
for sel, second in ((b"0", b"9"), (b"abc", b"-3"), (b"", b"17"), (b"1", b"1"), (b"2", b"2"),
                    (b"4", b"4"), (b"5", b"5"), (b"6", b"6"), (b"9", b"99"), (b"10", b"-7")):
    (pc, r0, sp), logs, regs = both(sel, second, b"6")
    assert pc == CALLEES[conv(sel)] and r0 == conv(second) and logs == [], (sel, hex(pc))
    cases += 1
    print("selector %-5r -> stop at callee %#x, r0 = %#x, no log" % (sel.decode(), pc, r0))
# 4. overflowing values: clamped to 0x7fffffff / 0x80000000, 0x22 stored at 0x644d30f4
for sel, third, word, logged in ((b"3", b"99999999999", 0x7fffffff, True),
                                 (b"7", b"-99999999999", 0x80000000, True),
                                 (b"8", b"2147483648", 0x7fffffff, True),
                                 (b"99999999999", b"6", 0x7fffffff, False),
                                 (b"-2147483649", b"6", 0x80000000, False)):
    (pc, r0, sp), logs, regs = both(sel, b"42", third)
    assert (pc, r0, sp) == (SENT, 0, STACK + 0x800) and regs == SAVED + [0x22]
    if logged:
        assert logs == [(FORMATS[int(sel)], word)], logs
    else:
        assert logs == []
    cases += 1
    print("selector %-12r third %-13r -> %#010x clamped, word 0x644d30f4 = 0x22, %s"
          % (sel.decode(), third.decode(), word, "log %#x" % logs[0][0] if logs else "no log"))
print("all %d cases passed" % cases)
PYTHON
```

## Receipts

- Command: `python -I replay.py <av-cam.bin>` (Python 3.14.5 with Unicorn 2.1.4). The snippet above was saved as `replay.py` (SHA-256 `acf11bea2cddc0d3cbe546015494304c81c4a48daa0487771fa9130c7d78ccde`, the snippet plus its trailing newline) and run twice.
- Both runs exit 0 and print 35 lines ending in "all 73 cases passed".
- stdout SHA-256 of both runs: `4199c679e1718c993c2cee479480bf7c132ef154d30a75e85a5668aa596d7583` (identical).

## Assumptions

- The argument block, the strings, r4-r11 and the stack are constructed state. Entry r0 is set to 4 and is not read.
- The words `0x6455e590` (`0x63e39710`) and `0x643a98f4` (0), the table at `0x63e39710` and the word `0x644d30f4` (0) keep their image values. Their run-time values on a camera are not observed.
- The eight other switch callees are boundaries. Their bodies are not executed and are not part of this contract.

## Not established

- Who reads the "cmdexe" table entry and calls `0x639f6108`. The Phase 0 `call_edge` table has no row with callee `0x639f6108` or `0x639f6109`. What the argument block holds on a camera, and why selectors 3, 7 and 8 are unsupported.
- The conversion path when the word `0x643a98f4` is nonzero (B.W to `0x63abb6b0`); overflow inputs were replayed only with the image value 0.
- What the other eight callees do, including the `ddl_jpeg_decode_sync` case 9, which logs only after `0x639f6060` returns.
- Any camera-side effect of the stub log helper, which in this image only returns 0.
