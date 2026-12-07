# E2724 - SA start callback dispatch in the srotate and stitch drivers

- **Date:** 2026-11-29

Two Shard 9R tags whose own code is a short callback shim. Input is the extracted ILCE-6400 2.00 ORIL image at 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Disassembly is Thumb via capstone, decoded from each function entry. The Phase 0 SQLite map (`function`, `call_edge`) served as a lead. `ddls_srotate_sa_start_cb` was located by E1929; `ddls_stitch_sa_start_cb` was located by the shard-only commit ccfbed6e, which has no evidence record.

The replay ran 532 bounded cases with Unicorn 2.1.4. It maps only the original code page 0x638b8000, the original table page 0x63e1f000 (read-only), the original state page 0x6432d000 with constructed words, a constructed request buffer (4-byte aligned) and a stack. Every read and write is checked against those ranges, and execution is capped at 64 instructions. Accepted stops are fetches of three unmapped addresses: the helper entry 0x638bb910, a constructed callback address 0x10031000, and the LR sentinel. No logger return or external callback is synthesized.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| ddls_srotate_sa_start_cb | Request-byte DRV-error report, 256-value code map stored to 0x6432d5e8, SA-error report, 7-entry table callback dispatch, NULL-callback report | 261 + 10 continuation | DECOMPILED |
| ddls_stitch_sa_start_cb | Request-byte DRV-error report, byte +0xa stored to 0x6432d5f4 and forwarded with word +0x20 to the registered callback, NULL-callback report | 261 | DECOMPILED |

Both stay DECOMPILED: each has unique code that is reached only after an external callee returns (listed per tag below), and this record does not synthesize that return.

## Helper 0x638bb910

Both functions pass a format string in r0 to 0x638bb910. Its body saves r0-r3, sets r1=0x81 (MOVS at 0x638bb912), calls 0x63abea24 with r0=sp+4 at 0x638bb922, then calls 0x635dd4ac at 0x638bb940. The replay stops at its entry with r0-r3 recorded; its body is outside this record. Other shard notes (for example `dda_jpg_close`) treat it as the reporting helper of the same source cluster.

## ddls_srotate_sa_start_cb

Function 0x638b8464..0x638b84ee (push {r4,lr}; literal pool 0x638b84f0..0x638b851b). Phase 0 records no call edge to it.

- DRV error: LDRB at 0x638b8468/0x638b846a read request bytes +6 and +7; CBNZ 0x638b846c / CBZ 0x638b846e. If either is nonzero, BL 0x638bb910 at 0x638b847c with r0=0x63f082ee "[ddls_srotate_sa_start_cb] SA DRV Err: 0x%08x : %s:%d" (LDR 0x638b8470, ADD 0x638b8478), r1=byte +7, r2=0x63f08324 "src/srotate/ddl_srotate.cpp" (LDR 0x638b8476, ADD 0x638b847a), r3=0x1d3 (MOVW 0x638b8472). Byte +6 is not passed. The replay confirms the state word is still unwritten at this stop. The continuation 0x638b8480 is the same code that both-zero requests run.
- Code map: LDRB at 0x638b8480 reads byte +0xa; CMP/BEQ/BLO/CMP/BNE at 0x638b8482..0x638b848a select 1 -> 0, 0 -> 3, 4 -> 6, any other byte -> 0xff, and STR at 0x638b84ac writes it to 0x6432d5e8 (PIC base 0x6432d5e4 from each of the four LDR/ADD pairs at 0x638b848e/0x638b8492, 0x638b8496/0x638b849a, 0x638b849e/0x638b84a2, 0x638b84a6/0x638b84aa). The replay checks all 256 byte values.
- SA error: LDR at 0x638b84b2 reloads the code; if nonzero, BL 0x638bb910 at 0x638b84bc with r0=0x63f08340 "[ddls_srotate_sa_start_cb] SA Err: 0x%08x" (LDR 0x638b84b6, ADD 0x638b84ba) and r1=code. E1929 listed this string as unreferenced; the pair at 0x638b84b6/0x638b84ba references it.
- Dispatch: LDR at 0x638b84c4 reads the word at 0x6432d5ec. If nonzero, r1=code (LDR 0x638b84ca), r0 = word [0x63e1f4c4 + 4*code] (PIC pair 0x638b84d0/0x638b84d2, LDR.W 0x638b84d4) when code <= 6 unsigned (CMP/BHI 0x638b84cc/0x638b84ce), else r0=0x20 (MOVS 0x638b84da); BLX r3 at 0x638b84dc, then POP at 0x638b84de. The original table words are 0, 0x21, 0x20, 4, 0x23, 3, 1.
- NULL callback: if the word is zero, r0=0x63f0836a "[ddls_srotate_sa_start_cb][Debug NG] CallBack Addr = NULL: 0x%08x" (LDR 0x638b84e0, ADD 0x638b84e4), r1=0 (LDR 0x638b84e2), POP.W {r4,lr} at 0x638b84e6 and tail B.W 0x638bb910 at 0x638b84ea.
- Registration: the whole-image PIC scan below finds base 0x6432d5e4 only in this function and at 0x638b866c/0x638b866e in Phase 0 function 0x638b851c. There, STR at 0x638b8670 stores entry r0, STR at 0x638b8672 stores the stack argument loaded by LDR r2,[sp,#0x104] at 0x638b8640 to 0x6432d5ec, and STR at 0x638b8676 stores zero to 0x6432d5e8. The same function forms Thumb address 0x638b8465 with LDR/ADD at 0x638b86c2/0x638b86c4 and stores it to [sp,#0xb8] at 0x638b86c6. Phase 0 records one caller of 0x638b851c, BL at 0x638bbed0 in 0x638bbe8c.

Why DECOMPILED: for codes 3, 6 and 0xff the dispatch runs only after the SA-error report returns. The instructions that compute those dispatches are shared with code 0, except MOVS r0,#0x20 at 0x638b84da (code 0xff only). The POP at 0x638b84de is reached only after the callback returns. A labelled supporting continuation replay enters at the shared instruction 0x638b84c0 with a constructed code word (0..7, 0xff, 0x80000000). It confirms the table and the unsigned bound; it is not a full-path proof. A grade raise would need a replay that reaches these instructions through original callee code without synthesis.

## ddls_stitch_sa_start_cb

Function 0x638b88d4..0x638b8914 (push {r4,lr}; literal pool 0x638b8914..0x638b8923). Phase 0 records no call edge to it.

- DRV error: LDRB at 0x638b88d8/0x638b88da read bytes +6 and +7; CBNZ 0x638b88dc / CBZ 0x638b88de. If either is nonzero, BL 0x638bb910 at 0x638b88ec with r0=0x63f083cf "[ddls_stitch_sa_start_cb] SA DRV Err: 0x%08x : %s:%d" (LDR 0x638b88e0, ADD 0x638b88e8), r1=byte +7, r2=0x63f08404 "src/stitch/ddl_stitch.cpp" (LDR 0x638b88e6, ADD 0x638b88ea), r3=0x411 (MOVW 0x638b88e2). The continuation 0x638b88f0 is the same code that both-zero requests run.
- Store and forward: the PIC pair 0x638b88f0/0x638b88f4 gives base 0x6432d5f0. LDRB at 0x638b88f2 reads byte +0xa and STR at 0x638b88f8 stores it zero-extended to 0x6432d5f4; LDR at 0x638b88f6 reads word +0x20 into r1. If the word at 0x6432d5f8 (LDR 0x638b88fa) is nonzero, BLX r3 at 0x638b8902 calls it with r0 = the stored byte (LDR 0x638b8900) and r1 = word +0x20, then POP at 0x638b8904. The replay checks all 256 byte values.
- NULL callback: otherwise r0=0x63f0841e "[ddls_stitch_sa_start_cb][Debug NG] CallBack Addr = NULL: 0x%08x" (LDR 0x638b8906, ADD 0x638b890a), r1=0 (LDR 0x638b8908), POP.W {r4,lr} at 0x638b890c and tail B.W 0x638bb910 at 0x638b8910. The byte store at 0x638b88f8 has already happened.
- Registration: Phase 0 function 0x638b8924 (callers: BL at 0x63d276e8 and 0x63d27742) forms base 0x6432d5f0 with LDR/ADD at 0x638b892c/0x638b8934. STR at 0x638b893a stores stack argument [sp,#0x88] (LDR 0x638b892e) to 0x6432d5f0, STR at 0x638b893e stores [sp,#0x98] (LDR 0x638b8932) to 0x6432d5f8, and STR at 0x638b8944 stores zero to 0x6432d5f4. LDR/ADD at 0x638b8962/0x638b8964 form 0x638b88d5, stored to [r4,#4] at 0x638b8966.

Why DECOMPILED: the POP at 0x638b8904 is reached only after the registered callback returns. All other instructions run as original code up to the helper or callback entry.

## Reference scan

A whole-image scan of 16-bit LDR rd,[pc,#imm] and 32-bit LDR.W rd,[pc,#imm] followed within 14 bytes by ADD rd,pc, plus all 4-byte-aligned data words, found these values only at the sites listed above: 0x6432d5e0..0x6432d5ff (also 0x638b88aa/0x638b88ae, 0x638b88c4/0x638b88c6, 0x638b8a38/0x638b8a3a, 0x638b8a46/0x638b8a4a for 0x6432d5e0, and 0x638b8c9e/0x638b8ca2, 0x638b8cc2/0x638b8cc4 for 0x6432d5fc; disassembled, these access only the byte at 0x6432d5e0 or words at 0x6432d600 and above, never 0x6432d5e4..0x6432d5fb), 0x638b8464/0x638b8465, 0x638b88d4/0x638b88d5 and 0x63e1f4c4..0x63e1f4df. No aligned data word holds any of these values. A second whole-image scan found no data word at any byte offset equal to the five tagged strings, the two file strings (0x63f08324, 0x63f08404), both entries (0x638b8464/0x638b8465, 0x638b88d4/0x638b88d5), 0x63e1f4c4 or the state words 0x6432d5e4, 0x6432d5e8, 0x6432d5ec, 0x6432d5f0, 0x6432d5f8. It also found no MOVT encoding with any of their high halves (0x638b, 0x63f0, 0x63e1, 0x6432) anywhere in the image, so no MOVW/MOVT pair builds them.

## Standalone verification

From the checkout root, supply the locally extracted ILCE-6400 2.00 firmware image and a Python environment with Unicorn 2.1.4. The script loads only the original pages named above and constructed state, and stops at the first unmapped fetch.

```sh
.venv/bin/python - firmware/extracted_Update_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin <<'PYTHON'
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
BASE, STACK, REQ, SENTINEL, CB = 0x635c6000, 0x10000000, 0x10010000, 0x10021000, 0x10031000
LOGGER = 0x638bb910
STATE_PAGE, TABLE_PAGE = 0x6432d000, 0x63e1f000
MARK = 0xa5a5a5a5

def page(va):
    return data[va - BASE:va - BASE + 4096]

def run(entry, code, request, state, sp_words=()):
    """Run original Thumb code from entry until it fetches an unmapped stop address."""
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(code[0] & ~0xfff, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(code[0] & ~0xfff, page(code[0] & ~0xfff))
    vm.mem_map(TABLE_PAGE, 4096, u.UC_PROT_READ)
    vm.mem_write(TABLE_PAGE, page(TABLE_PAGE))
    vm.mem_map(STATE_PAGE, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(STATE_PAGE, page(STATE_PAGE))
    for va, word in state.items():
        vm.mem_write(va, pack("<I", word))
    vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_map(REQ, 4096, u.UC_PROT_READ)
    vm.mem_write(REQ, request)
    vm.reg_write(UC_ARM_REG_R0, REQ)
    vm.reg_write(UC_ARM_REG_SP, STACK + 0x800)
    vm.mem_write(STACK + 0x800, b"".join(pack("<I", w) for w in sp_words))
    vm.reg_write(UC_ARM_REG_LR, SENTINEL | 1)
    state_lo, state_hi = min(state), max(state) + 4
    stops = []

    def fetch(machine, pc, n, _):
        assert code[0] <= pc < pc + n <= code[1], hex(pc)

    def reads(machine, access, addr, n, value, _):
        assert (code[0] <= addr < addr + n <= code[1] + 0x40
                or 0x63e1f4c4 <= addr < addr + n <= 0x63e1f4e0
                or state_lo <= addr < addr + n <= state_hi
                or REQ <= addr < addr + n <= REQ + 0x40
                or STACK <= addr < addr + n <= STACK + 4096), (hex(addr), n)

    def writes(machine, access, addr, n, value, _):
        assert (STACK <= addr < addr + n <= STACK + 4096
                or state_lo <= addr < addr + n <= state_hi), (hex(addr), n)

    def stop(machine, kind, addr, n, value, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr in (LOGGER, CB, SENTINEL), hex(addr)
        regs = tuple(vm.reg_read(r) for r in (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3))
        stops.append((addr, regs, vm.reg_read(UC_ARM_REG_LR)))
        return False

    vm.hook_add(u.UC_HOOK_CODE, fetch)
    vm.hook_add(u.UC_HOOK_MEM_READ, reads)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, writes)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, stop)
    try:
        vm.emu_start(entry | 1, 0, count=64)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert len(stops) == 1, stops
    words = {va: unpack("<I", bytes(vm.mem_read(va, 4)))[0] for va in state}
    return stops[0], words

def request(b6, b7, b10, w20=0):
    raw = bytearray(0x40)
    raw[6], raw[7], raw[10] = b6, b7, b10
    raw[0x20:0x24] = pack("<I", w20)
    return bytes(raw)

TABLE = unpack("<7I", page(TABLE_PAGE)[0x4c4:0x4e0])
assert TABLE == (0, 0x21, 0x20, 4, 0x23, 3, 1)
cases = {"srotate": 0, "stitch": 0, "continuation": 0}

# ddls_srotate_sa_start_cb, 0x638b8464..0x638b84ee; state 0x6432d5e4/+4/+8.
SR = (0x638b8464, 0x638b84ee)
SR_CODE, SR_CB = 0x6432d5e8, 0x6432d5ec
for b6, b7 in ((1, 0), (0, 7), (0xff, 0xff), (0x80, 1)):
    (pc, regs, lr), words = run(SR[0], SR, request(b6, b7, 1), {SR_CODE: MARK, SR_CB: CB | 1})
    assert pc == LOGGER and regs == (0x63f082ee, b7, 0x63f08324, 0x1d3)
    assert words[SR_CODE] == MARK
    cases["srotate"] += 1
for b10 in range(256):
    (pc, regs, lr), words = run(SR[0], SR, request(0, 0, b10), {SR_CODE: MARK, SR_CB: CB | 1})
    code = {1: 0, 0: 3, 4: 6}.get(b10, 0xff)
    assert words[SR_CODE] == code
    if code == 0:
        assert pc == CB and regs[:2] == (TABLE[0], 0) and lr == 0x638b84df
    else:
        assert pc == LOGGER and regs[:2] == (0x63f08340, code)
    cases["srotate"] += 1
(pc, regs, lr), words = run(SR[0], SR, request(0, 0, 1), {SR_CODE: MARK, SR_CB: 0})
assert pc == LOGGER and regs[:2] == (0x63f0836a, 0) and lr == SENTINEL | 1 and words[SR_CODE] == 0
cases["srotate"] += 1

# Supporting continuation replay entered at the shared instruction 0x638b84c0
# with a constructed code word (no logger return is synthesized).
for code in (0, 1, 2, 3, 4, 5, 6, 7, 0xff, 0x80000000):
    (pc, regs, lr), words = run(0x638b84c0, SR, b"\0" * 0x40, {SR_CODE: code, SR_CB: CB | 1})
    assert pc == CB and regs[:2] == ((TABLE[code] if code <= 6 else 0x20), code)
    cases["continuation"] += 1

# ddls_stitch_sa_start_cb, 0x638b88d4..0x638b8914; state 0x6432d5f0/+4/+8.
ST = (0x638b88d4, 0x638b8914)
ST_CODE, ST_CB = 0x6432d5f4, 0x6432d5f8
for b6, b7 in ((1, 0), (0, 9), (0xff, 0xff), (0x40, 2)):
    (pc, regs, lr), words = run(ST[0], ST, request(b6, b7, 3, 0x1234), {ST_CODE: MARK, ST_CB: CB | 1})
    assert pc == LOGGER and regs == (0x63f083cf, b7, 0x63f08404, 0x411)
    assert words[ST_CODE] == MARK
    cases["stitch"] += 1
for b10 in range(256):
    w20 = 0x9e3779b9 ^ (b10 * 0x01010101)
    (pc, regs, lr), words = run(ST[0], ST, request(0, 0, b10, w20), {ST_CODE: MARK, ST_CB: CB | 1})
    assert pc == CB and regs[:2] == (b10, w20) and lr == 0x638b8905 and words[ST_CODE] == b10
    cases["stitch"] += 1
(pc, regs, lr), words = run(ST[0], ST, request(0, 0, 0x5a, 7), {ST_CODE: MARK, ST_CB: 0})
assert pc == LOGGER and regs[:2] == (0x63f0841e, 0) and lr == SENTINEL | 1 and words[ST_CODE] == 0x5a
cases["stitch"] += 1

print("srotate: DRV-error logger, 256-byte code map {1:0,0:3,4:6,else:0xff}, SA-error logger, table callback, NULL-callback logger:", cases["srotate"], "cases")
print("srotate continuation from 0x638b84c0: table", [hex(x) for x in TABLE], "index>6 -> 0x20:", cases["continuation"], "cases")
print("stitch: DRV-error logger, byte +0xa stored and forwarded with word +0x20, NULL-callback logger:", cases["stitch"], "cases")
PYTHON
```

## Receipts

Two runs printed the same three lines, stdout SHA-256 `c193667ac4586bdbc6938427fe0037e24adc019f465b60531c4b41befa066e0e` both times:

```text
srotate: DRV-error logger, 256-byte code map {1:0,0:3,4:6,else:0xff}, SA-error logger, table callback, NULL-callback logger: 261 cases
srotate continuation from 0x638b84c0: table ['0x0', '0x21', '0x20', '0x4', '0x23', '0x3', '0x1'] index>6 -> 0x20: 10 cases
stitch: DRV-error logger, byte +0xa stored and forwarded with word +0x20, NULL-callback logger: 261 cases
```

## Assumptions

- The request pointer in r0 is 4-byte aligned in the replay. Byte loads do not depend on this. The replay keeps the base of the word load at +0x20 aligned; behaviour for an unaligned base is not tested.
- Constructed state words stand in for whatever 0x638b851c and 0x638b8924 stored at run time. The original image holds zero at 0x6432d5e0..0x6432d5ff.

## Not established

What SA, srotate and ddls stand for. The meaning of request bytes +6, +7, +0xa and word +0x20, and of the code values and table words. Which functions are registered at 0x6432d5ec and 0x6432d5f8 at run time. Who invokes the callbacks formed at 0x638b86c2 and 0x638b8962. The body and output of 0x638bb910. Behaviour on the camera.
