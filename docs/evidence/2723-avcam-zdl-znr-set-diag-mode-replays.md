# E2723 - ZDL, ZNR and SET_DIAG_MODE: replayed guard, selector and store paths

- **Date:** 2026-11-29
- **Scope:** offline static disassembly and bounded Unicorn replay of original Thumb code. No camera, no USB, no network.

## Provenance

Input is the extracted ILCE-6400 2.00 ORIL image `av-cam.bin` at base 0x635c6000, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Disassembly uses capstone (Thumb). The replay uses Unicorn 2.1.4 under Python 3.14. Every cited address below was decoded from the start of its enclosing routine (0x63bee8bc, 0x63bee8d0, 0x63bee8f4, 0x639efc18, 0x639efcbc, 0x63a003b0) or a callee entry, and reproduces with `python -m tools.research.bl_disasm dis <addr> 16 --file av-cam.bin --base 0x635c6000`.

Located by: the three LOCATED notes on main in `docs/avcam-map/shards/S9R_residue.json`. The ZDL and ZNR notes cite no evidence record; the SET_DIAG_MODE note cites none either, and [E0764](0764-avcam-2a-statecache-cdiag-seqid-pmv-located.md) (shard 2A CDIAG record) describes 0x63a003b0 storing mode and func at `[r0+4]`/`[r0+5]`. The Phase 0 SQLite `string_tag` table lists two strings for each of the three tags. A whole-image byte search finds a third `[ZNR]` string that the Phase 0 string table does not list (see ZNR).

Reference scan. A whole-image scan (`refscan` in the receipts section) searched for each tag string and each routine entry: aligned and unaligned little-endian data words equal to the address or address|1; 16-bit `LDR rd,[pc,#imm]` and 32-bit `LDR.W rd,[pc,#+-imm]` followed within 16 bytes by `ADD rd,pc` with the same rd; MOVW/MOVT pairs within 32 bytes; and Thumb-2 T4 BL/B.W/BLX encodings. Result: no data word for any of the six strings or six entries; each string is reached only by the PIC pairs cited below; callers of the entries are listed per tag. Results of that scan are the basis of every "only" below.

The replay maps the whole image read/execute, a private stack and two private 4 KiB pages (object at 0x10002000, request at 0x10004000) prefilled with 0xcc, and an unmapped return sentinel 0x10010000 in LR. Hooks assert that every executed PC lies in a declared code window, every read lies in a declared code window, a declared image data word or the private pages, and every write lies in the private pages. Execution stops at the sentinel or at a declared callee entry (state recorded before the callee runs). No logger return or external callback is synthesized, and no callee result is constructed. The only callees executed are original code: the stub at 0x63c154f4 (`push {r0-r3}; movs r0,#0; add sp,#0x10; bx lr`, the same stub E0776 runs for EVF), the leaf setters 0x63d68e5e, 0x63d68e3e, 0x63d65eac, the getter 0x63a01bbc, the ring helpers 0x63d65eb4 and 0x63d65f14, and the signed divide-with-remainder pair 0x635da034/0x635d9da6. All private bases are word aligned; the replayed code contains no LDRD/STRD and its only LDM/STM are PUSH/POP on the aligned stack.

| Tag | Complete observed surface | Cases | Grade |
| --- | --- | --- | --- |
| ZDL | Three null guards: both outcomes of each, to the format callee or the tail/called setter entry, with register and stack effects | 24 | DECOMPILED |
| ZNR | Selector 0x639efcbc complete (two image-word pairs, full-width miss to the stub with its original return); routine 0x639efc18 replayed for request word 1, 2 and other values to its first unreplayed callee or its complete zero return; a third string 0x63f57a8e, outside the Phase 0 string table, is listed but not replayed | 58 | DECOMPILED |
| SET_DIAG_MODE | Straight-line routine 0x63a003b0 through every original callee to the entry of 0x63d691f6 with all stores and all outgoing arguments | 8 | DECOMPILED |

None of the three is SPEC_READY: each has own code that can only be reached after a callee this replay does not run (listed per tag).

## ZDL

Strings 0x63f896a0 "YC: [ZDL] CamCore HeadZdlSetter is NULL" and 0x63f896c8 "YC: [ZDL] DFECore ImgSrswSetter is NULL". The reference scan finds 0x63f896a0 only at the pairs 0x63bee8be/0x63bee8c0 and 0x63bee8d4/0x63bee8d6, and 0x63f896c8 only at 0x63bee8f6/0x63bee8f8. The word at 0x63bee8b8 before the first routine is the literal loaded by LDR r3,[pc,#0x20] at 0x63bee894 in the preceding function 0x63bee874 (decoded from its PUSH), which ends with B.W at 0x63bee8a6. Phase 0 lists 0x63bee874 (92 bytes) and 0x63bee8d0 (58 bytes), so its ranges include 0x63bee8bc and 0x63bee8f4; this record treats those two addresses as separate entries because they are branch targets. Callers found by the BL/B.W scan: B.W at 0x63dc798c to 0x63bee8bc, B.W at 0x63dc797e to 0x63bee8d0, BL at 0x63dc795e and 0x63dc7974 to 0x63bee8f4.

- 0x63bee8bc: CBNZ r0 at 0x63bee8bc. r0 == 0: r0 = 0x63f896a0 (LDR/ADD 0x63bee8be/0x63bee8c0), tail B.W 0x6393ff0c at 0x63bee8c2 (0x6393ff0c receives the format in r0). r0 != 0: tail B.W 0x63cc993a at 0x63bee8c6 with r0 unchanged.
- 0x63bee8d0: PUSH {r0,r1,r2,lr}, CBNZ r0 at 0x63bee8d2. r0 == 0: r0 = 0x63f896a0 (0x63bee8d4/0x63bee8d6), BL 0x6393ff0c at 0x63bee8d8, then B 0x63bee8ee at 0x63bee8dc. r0 != 0: r1 = sp+4 (0x63bee8de), r3 = 0 (0x63bee8e0), bytes [sp+4] and [sp+5] cleared (STRB.W 0x63bee8e2, 0x63bee8e6), BL 0x63cc993a at 0x63bee8ea with r0 unchanged. Both paths end at POP {r1,r2,r3,pc} at 0x63bee8ee.
- 0x63bee8f4: CBNZ r0 at 0x63bee8f4. r0 == 0: r0 = 0x63f896c8 (0x63bee8f6/0x63bee8f8), tail B.W 0x6393ff0c at 0x63bee8fa. r0 != 0: tail B.W 0x63cdd10a at 0x63bee8fe.

Replay, eight r0 values per routine (0, 1, 2, 3, 0x100, 0x101, 0x80000000, 0xffffffff), r1..r3 seeded 0x11111111/0x22222222/0x33333333: the test is the full 32-bit r0 (every nonzero value takes the setter branch). For the two tail routines LR still holds the caller's return and SP and r1..r3 are unchanged at the stop. For 0x63bee8d0 the stops carry LR 0x63bee8dd (format path, r1..r3 unchanged) or 0x63bee8ef (setter path, r1 = sp+4, r3 = 0, cleared bytes at sp+4/sp+5, entry r0 saved at [sp]). Grade DECOMPILED: the two tail routines run completely, but the B at 0x63bee8dc and the POP at 0x63bee8ee of 0x63bee8d0 are reached only after 0x6393ff0c or 0x63cc993a returns, and neither callee is replayed. Raising it would need an original-code run of both callees from this state.

## ZNR

Strings 0x63f57aea "[AIP][ZNR] SharedAdr: %x" (only reference: pair 0x639efc2e/0x639efc38) and 0x63f57b03 "[AIP][ZNR]SetInstanceNumberExec Err %d" (only reference: pair 0x639efcea/0x639efcec). Callers found by the BL/B.W scan: BL at 0x63d668ca to 0x639efc18; BL at 0x63d668ee and 0x63d66902 to 0x639efcbc.

A third, newline-terminated string carries the tag: 0x63f57a8e "[SA][ZNR] timingVfc INVALID tV[0] %x tV[1] %x tV[2] %x". It is not in the Phase 0 string table, and the `refscan` program below does not include it. A separate whole-image scan of data words and LDR-literal + `ADD rd,pc` pairs finds no data word and two PIC pairs: LDR/ADD 0x639ef904/0x639ef90a in 0x639ef890 and 0x639efa8c/0x639efa92 in 0x639efa1c (each decoded from that BL target). Both are callees of 0x639efc18 (BL 0x639efc9e to 0x639ef890, BL 0x639efc86 to 0x639efa1c), in its unreplayed code after 0x63c01d7c. This string is not replayed and does not change the grade.

Selector 0x639efcbc (no PUSH; r0 = object, r1 = selector). LDR r3 literal 0x639efcf4 plus ADD r3,pc at 0x639efcc2 gives 0x645a21e4. STR.W r1,[r0,#0x100] at 0x639efcbe always stores the full selector. CBZ r1 at 0x639efcc4, CMP r1,#1 / BNE at 0x639efcc6/0x639efcc8:
- r1 == 0 (0x639efccc..0x639efcd6, then 0x639efce2..0x639efce8): +0x104 = word at 0x645a8e3c = 0x63d66631, +0x108 = word at 0x645a7c44 = 0x63d66655.
- r1 == 1 (0x639efcd8..0x639efce8): +0x104 = word at 0x645ab700 = 0x63d6661f, +0x108 = word at 0x645a8070 = 0x63d66643.
- any other r1: r0 = 0x63f57b03 (0x639efcea/0x639efcec), tail B.W 0x63c154f4 at 0x639efcee with r1 unchanged; the stub returns r0 = 0 to the caller and +0x104/+0x108 are not written.
The four image words are odd values inside the image address range; what they point to is not examined here. Ten selectors (0, 1, 2, 3, 0x100, 0x101, 0x80000000, 0xffffffff, 0xffffff00, 0xffffff01) show the comparisons use the full 32-bit value. This routine runs completely as original code on all three paths.

Routine 0x639efc18 (PUSH {r4,r5,r6,lr}; r4 = object, r5 = request, r6 = request word +0). CMP r6,#1 at 0x639efc20 (BNE 0x639efc22) and CMP r6,#2 at 0x639efc52 (BNE 0x639efc54) select three paths:
- r6 == 1: BL 0x63d65eb4 at 0x639efc28 with r1 = request+0x20. If object byte +6 <= 2 (CMP/BHI 0x63d65eba/0x63d65ebc) the helper stores the request word +0x20 at object+8+4*(byte +5) (STR 0x63d65ecc), sets byte +5 to (old+1) mod 3 (BL 0x635da034 at 0x63d65ece, STRB 0x63d65ed6) and increments byte +6 (STRB 0x63d65ed2); otherwise it returns 1 at 0x63d65eda without a store. Then +0xf0 = request word +0x1c plus 0x4000 (LDR 0x639efc2c, ADD.W 0x639efc30, STR.W 0x639efc34), and BL 0x63c154f4 at 0x639efc3a runs with r0 = 0x63f57aea and r1 = that value. The replay stops at the entry of 0x63d664f4 (BL at 0x639efc40) with r0 = object.
- r6 == 2: BL 0x63d65f14 at 0x639efc5a does the same ring update on bytes +0x15/+0x16 and slots object+0x18+4*index (STR 0x63d65f2c); BL 0x63d65eac at 0x639efc62 with r1 = 4 (0x639efc60) stores 4 at +0x24.
- other r6: no store.
For r6 != 1, LDR.W r0,[r4,#0xf0] at 0x639efc66 and CBZ at 0x639efc6a: zero returns 0 (0x639efcb4/0x639efcb6, completed to the sentinel); nonzero stops at the entry of 0x63c01d7c (BL at 0x639efc70) with r0 = that word, r1 = 0x10, r2 = 3. The request page is never written.
Cases: request word +0 in {0, 1, 2, 3, 0xffffffff, 0x101}, ring (count, index) in {(0,0), (2,2), (3,1), (0xff,0)}, object +0xf0 in {0, 0x40000000}: 48 cases. Grade DECOMPILED: the selector is complete, but in 0x639efc18 the code after 0x63d664f4 (r6 == 1) and after 0x63c01d7c (nonzero +0xf0) is not replayed. 0x63d664f4 itself calls 0x639ee04c, 0x639ee0f8, 0x63c01d7c, 0x63ab877c and 0x63ab8098 (BL/BLX at 0x63d66500, 0x63d6650a, 0x63d6651c, 0x63d66528, 0x63d66532); 0x63c01d7c is not examined. Raising the grade would need original-code runs of both callees.

## SET_DIAG_MODE

Strings 0x63f5973c "[CDIAG][CTRLCORE][SET_DIAG_MODE] mode[0x%02X] func[0x%02X]" (only reference: pair 0x63a003d6/0x63a003dc) and 0x63f59777 "[CDiag CdCtrlCore][SET_DIAG_MODE] mode[0x%02X] func[0x%02X]" (only reference: pair 0x63a003f2/0x63a003f4). The untagged 0x63f5971b "[CDIAG][CTRLCORE]SetDiagMode !!" is reached only by 0x63a003c0/0x63a003c2. Caller found by the BL/B.W scan: B.W at 0x63a009ae to 0x63a003b0.

0x63a003b0 has no conditional branch. PUSH {r0,r1,r2,r4,r5,r6,r7,lr}; r5 = object, r6 = mode, r7 = func. BL 0x63d68e5e at 0x63a003ba with r1 = 0 stores 0 to object+0x2d8 and returns 0 into r4 (0x63a003be). BL 0x63c154f4 at 0x63a003c4 runs with r0 = 0x63f5971b, r1 = 0, r2 = func. ORR.W r1,r6,r7,LSL #8 at 0x63a003c8, STRB mode at +4 (0x63a003cc), STRB func at +5 (0x63a003d0), and BL 0x63d68e3e at 0x63a003d2 stores the halfword (mode | func<<8) & 0xffff at +6. BL 0x63c154f4 at 0x63a003de runs with r0 = 0x63f5973c, r1 = byte +4, r2 = byte +5. BL 0x63a01bbc at 0x63a003e2 returns the word at image address 0x645a5c94 (literals 0x63a01bc8/0x63a01bcc, LDR 0x63a01bc2), which is 0x6438e1b8. The replay stops at the entry of 0x63d691f6 (BL at 0x63a003f6), which receives the format 0x63f59777 in r3, with r0 = 0x6438e1b8, r1 = 0 (0x63a003e8), r2 = 2 (0x63a003ea), r3 = 0x63f59777, [sp] = byte +4, [sp+4] = byte +5 (0x63a003e6..0x63a003f0) and r4 = 0.

Eight (mode, func) pairs: (0,0), (1,1), (0x7f,0x80), (0xff,0xff), (0x1234,0x56), (0x12345678,0x9abcdef0), (0xffffffff,0xffffffff), (0x100,1). Only bytes +4..+7 and +0x2d8..+0x2db of the object change. Bits 8..15 of mode are ORed into the high byte of the +6 halfword: (0x1234,0x56) gives 0x5634, (0x100,1) gives 0x0100, (0x12345678,0x9abcdef0) gives 0xf678. Grade DECOMPILED: MOV r0,r4 at 0x63a003fa and POP at 0x63a003fc are reached only after 0x63d691f6 returns. With r2 = 2 the check at 0x63d6915a..0x63d69160 returns 1, and BL 0x63d69186 at 0x63d69208 then calls 0x635dd1f0 (BL at 0x63d6918c), which calls through a pointer read via a GOT word and two further loads at +0x14 and +0x158 (BLX r3 at 0x635dd200); the run-time values of those loads are not established, and replacing the target would be a synthesized callee, which the repository does not do. Domain note: the strings name a JPEG diagnostic controller (CDIAG, CdCtrlCore), which E0764 records under shard 2A; the tag stays in S9R.

## Standalone verification

From the checkout root, with Python and Unicorn 2.1.4, save the program below as `verify_e2723.py` outside the repository and pass the locally extracted image path. It asserts every result stated above and prints one line per case.

```sh
python verify_e2723.py /path/to/av-cam.bin > e2723-run1.txt
python verify_e2723.py /path/to/av-cam.bin > e2723-run2.txt
cmp e2723-run1.txt e2723-run2.txt && shasum -a 256 e2723-run1.txt
```

```python
"""E2723 replay: ZDL guards, ZNR routines, SET_DIAG_MODE stores (av-cam.bin 2.00)."""
from hashlib import sha256
from pathlib import Path
from struct import pack, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as a

DATA = Path(sys.argv[1]).read_bytes()
assert len(DATA) == 16674456
assert sha256(DATA).hexdigest() == "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
STACK, OBJ, REQ, SENTINEL = 0x10000000, 0x10002000, 0x10004000, 0x10010000
STUB = (0x63c154f4, 0x63c154fc)          # push {r0-r3}; movs r0,#0; add sp,#16; bx lr
DIV = [(0x635da034, 0x635da04e), (0x635d9da6, 0x635da034)]
word = lambda addr: unpack_from("<I", DATA, addr - BASE)[0]
REGS = [getattr(a, "UC_ARM_REG_R%d" % i) for i in range(13)]


def run(entry, regs, code, data, stops, obj=b"", req=b""):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(BASE, (len(DATA) + 0xfff) & ~0xfff, u.UC_PROT_READ | u.UC_PROT_EXEC)
    vm.mem_write(BASE, DATA)
    vm.mem_map(STACK, 0x6000, u.UC_PROT_READ | u.UC_PROT_WRITE)
    vm.mem_write(OBJ, obj.ljust(0x1000, b"\xcc"))
    vm.mem_write(REQ, req.ljust(0x1000, b"\xcc"))
    for reg, val in zip(REGS, regs):
        vm.reg_write(reg, val)
    vm.reg_write(a.UC_ARM_REG_SP, STACK + 0x1000)
    vm.reg_write(a.UC_ARM_REG_LR, SENTINEL | 1)
    rw = [(STACK, STACK + 0x1000), (OBJ, OBJ + 0x1000), (REQ, REQ + 0x1000)]
    seen, logs, out = [], [], {}

    def code_hook(m, pc, n, _):
        if pc in stops:
            out["stop"] = pc
            m.emu_stop()
            return
        assert any(lo <= pc and pc + n <= hi for lo, hi in code), hex(pc)
        seen.append(pc)
        if pc == STUB[0]:
            logs.append(tuple(m.reg_read(r) for r in REGS[:3]))

    def read_hook(m, kind, addr, n, val, _):
        assert any(lo <= addr and addr + n <= hi for lo, hi in rw + code + data), (hex(addr), n)

    def write_hook(m, kind, addr, n, val, _):
        assert any(lo <= addr and addr + n <= hi for lo, hi in rw), (hex(addr), n)

    def bad(m, kind, addr, n, val, _):
        assert kind == u.UC_MEM_FETCH_UNMAPPED and addr == SENTINEL, (kind, hex(addr))
        out["stop"] = SENTINEL
        return False

    vm.hook_add(u.UC_HOOK_CODE, code_hook)
    vm.hook_add(u.UC_HOOK_MEM_READ, read_hook)
    vm.hook_add(u.UC_HOOK_MEM_WRITE, write_hook)
    vm.hook_add(u.UC_HOOK_MEM_INVALID, bad)
    try:
        vm.emu_start(entry | 1, 0, count=2000)
    except u.UcError as err:
        assert err.errno == u.UC_ERR_FETCH_UNMAPPED
    assert "stop" in out, "no accepted stop"
    regs = [vm.reg_read(r) for r in REGS[:4]]
    sp = vm.reg_read(a.UC_ARM_REG_SP)
    return dict(stop=out["stop"], r=regs, r4=vm.reg_read(a.UC_ARM_REG_R4), lr=vm.reg_read(a.UC_ARM_REG_LR), sp=sp,
                stack=bytes(vm.mem_read(sp, 8)), obj=bytes(vm.mem_read(OBJ, 0x1000)),
                req=bytes(vm.mem_read(REQ, 0x1000)), logs=logs, n=len(seen))


def diff(after, before):
    before = before.ljust(len(after), b"\xcc")
    return [(i, after[i]) for i in range(len(after)) if after[i] != before[i]]


def h(v):
    return "0x%x" % v


cases = 0
WIDE = (0, 1, 2, 3, 0x100, 0x101, 0x80000000, 0xffffffff)

# ---- ZDL: three guard entries -------------------------------------------------
ZDL = [(0x63bee8bc, 0x63bee8ca, 0x63bee8cc, 0x63cc993a, 0x63f896a0, True),
       (0x63bee8d0, 0x63bee8f0, 0x63bee8f0, 0x63cc993a, 0x63f896a0, False),
       (0x63bee8f4, 0x63bee902, 0x63bee904, 0x63cdd10a, 0x63f896c8, True)]
PRINT = 0x6393ff0c
for entry, end, lit, setter, fmt, tail in ZDL:
    for r0 in WIDE:
        res = run(entry, (r0, 0x11111111, 0x22222222, 0x33333333),
                  [(entry, end), (lit, lit + 4)], [], {PRINT, setter})
        if r0 == 0:
            assert res["stop"] == PRINT and res["r"][0] == fmt
        else:
            assert res["stop"] == setter and res["r"][0] == r0
        if tail:
            assert res["lr"] == SENTINEL | 1 and res["sp"] == STACK + 0x1000
            assert res["r"][1:] == [0x11111111, 0x22222222, 0x33333333]
        else:
            assert res["sp"] == STACK + 0x1000 - 16
            if r0 == 0:
                assert res["lr"] == 0x63bee8dd
                assert res["r"][1:] == [0x11111111, 0x22222222, 0x33333333]
            else:
                assert res["lr"] == 0x63bee8ef and res["r"][1] == res["sp"] + 4
                assert res["stack"][4:6] == b"\0\0" and res["r"][3] == 0
                assert unpack_from("<I", res["stack"], 0)[0] == r0
        cases += 1
        print("ZDL", h(entry), h(r0), "stop", h(res["stop"]), "r0", h(res["r"][0]),
              "r1", h(res["r"][1]), "lr", h(res["lr"]))

# ---- ZNR routine at 0x639efcbc --------------------------------------------------
R2 = [(0x639efcbc, 0x639efcf2), (0x639efcf4, 0x639efd0c), STUB]
got = 0x639efcc6 + word(0x639efcf4)
slots = [got + word(x) for x in (0x639efcf8, 0x639efcfc, 0x639efd00, 0x639efd04)]
for r1 in WIDE + (0xffffff00, 0xffffff01):
    res = run(0x639efcbc, (OBJ, r1, 0, 0), R2, [(s, s + 4) for s in slots], set())
    assert res["stop"] == SENTINEL
    d = diff(res["obj"], b"")
    got_words = [unpack_from("<I", res["obj"], o)[0] for o in (0x100, 0x104, 0x108)]
    assert got_words[0] == r1
    if r1 in (0, 1):
        exp = [word(slots[0]), word(slots[1])] if r1 == 0 else [word(slots[2]), word(slots[3])]
        assert got_words[1:] == exp and res["logs"] == [] and {i for i, _ in d} <= set(range(0x100, 0x10c))
    else:
        assert res["logs"] == [(0x63f57b03, r1, 0)] and res["r"][0] == 0
        assert {i for i, _ in d} <= set(range(0x100, 0x104)) and res["obj"][0x104:0x10c] == b"\xcc" * 8
    cases += 1
    print("ZNR-sel", h(r1), "+100", h(got_words[0]), "+104", h(got_words[1]), "+108", h(got_words[2]),
          "log", [tuple(map(h, x)) for x in res["logs"]], "r0", h(res["r"][0]))

# ---- ZNR routine at 0x639efc18 --------------------------------------------------
R1 = [(0x639efc18, 0x639efcb8), (0x639efcb8, 0x639efcbc), STUB, (0x63d65eac, 0x63d65eb0),
      (0x63d65eb4, 0x63d65ede), (0x63d65f14, 0x63d65f3e)] + DIV
C01, C64 = 0x63c01d7c, 0x63d664f4
for sel in (0, 1, 2, 3, 0xffffffff, 0x101):
    for count, idx in ((0, 0), (2, 2), (3, 1), (0xff, 0)):
        for f0 in (0, 0x40000000):
            obj = bytearray(b"\xcc" * 0x200)
            for off in (5, 0x15):
                obj[off] = idx
            for off in (6, 0x16):
                obj[off] = count
            obj[0xf0:0xf4] = pack("<I", f0)
            req = bytearray(b"\xcc" * 0x40)
            req[0:4] = pack("<I", sel)
            req[0x1c:0x20] = pack("<I", 0x20000000)
            req[0x20:0x24] = pack("<I", 0xa5a5a5a5)
            res = run(0x639efc18, (OBJ, REQ, 0, 0), R1, [], {C01, C64}, bytes(obj), bytes(req))
            d = diff(res["obj"], bytes(obj))
            assert diff(res["req"], bytes(req)) == []
            if sel == 1:
                assert res["stop"] == C64 and res["r"][0] == OBJ
                assert [x[:2] for x in res["logs"]] == [(0x63f57aea, 0x20004000)]
                assert unpack_from("<I", res["obj"], 0xf0)[0] == 0x20004000
            elif sel == 2:
                assert res["logs"] == [] and unpack_from("<I", res["obj"], 0x24)[0] == 4
            else:
                assert res["logs"] == [] and d == []
            if sel != 1:
                assert res["stop"] == (C01 if f0 else SENTINEL)
                if f0:
                    assert res["r"][:3] == [f0, 0x10, 3]
                else:
                    assert res["r"][0] == 0
            ring = 6 if sel == 1 else 0x16
            if sel in (1, 2):
                if count <= 2:
                    slot = (8 if sel == 1 else 0x18) + idx * 4
                    assert unpack_from("<I", res["obj"], slot)[0] == 0xa5a5a5a5
                    assert res["obj"][ring] == count + 1 and res["obj"][ring - 1] == (idx + 1) % 3
                else:
                    assert res["obj"][ring] == count and res["obj"][ring - 1] == idx
            cases += 1
            print("ZNR-req", h(sel), "count", h(count), "idx", h(idx), "f0", h(f0), "stop", h(res["stop"]),
                  "r0-r2", " ".join(map(h, res["r"][:3])), "log", [tuple(map(h, x)) for x in res["logs"]],
                  "changed", " ".join("+%x=%02x" % x for x in d))

# ---- SET_DIAG_MODE at 0x63a003b0 ----------------------------------------------
SDM = [(0x63a003b0, 0x63a003fe), (0x63a00400, 0x63a0040c), STUB, (0x63d68e5e, 0x63d68e66),
       (0x63d68e3e, 0x63d68e44), (0x63a01bbc, 0x63a01bd0)]
LOGGER = 0x63d691f6
gslot = 0x63a01bc4 + word(0x63a01bc8) + word(0x63a01bcc)
for mode, func in ((0, 0), (1, 1), (0x7f, 0x80), (0xff, 0xff), (0x1234, 0x56), (0x12345678, 0x9abcdef0),
                   (0xffffffff, 0xffffffff), (0x100, 1)):
    res = run(0x63a003b0, (OBJ, mode, func, 0), SDM, [(gslot, gslot + 4)], {LOGGER})
    m8, f8 = mode & 0xff, func & 0xff
    assert res["stop"] == LOGGER
    assert res["r"] == [word(gslot), 0, 2, 0x63f59777] and res["r4"] == 0
    assert res["stack"] == pack("<II", m8, f8)
    assert res["logs"] == [(0x63f5971b, 0, func), (0x63f5973c, m8, f8)]
    half = (mode | (func << 8)) & 0xffff
    assert res["obj"][4:8] == bytes([m8, f8]) + pack("<H", half)
    assert res["obj"][0x2d8:0x2dc] == b"\0\0\0\0"
    assert {i for i, _ in diff(res["obj"], b"")} <= set(range(4, 8)) | set(range(0x2d8, 0x2dc))
    cases += 1
    print("SET_DIAG_MODE", h(mode), h(func), "stop", h(res["stop"]), "r0-r4", " ".join(map(h, res["r"] + [res["r4"]])),
          "sp", res["stack"].hex(), "+4..+7", res["obj"][4:8].hex(), "+2d8", res["obj"][0x2d8:0x2dc].hex(),
          "logs", [tuple(map(h, x)) for x in res["logs"]])
print("cases", cases)
```

The reference scan is a separate program (`refscan_e2723.py`); its first argument is the image, the second the comma-separated string addresses, the third the comma-separated entries:

```sh
python refscan_e2723.py /path/to/av-cam.bin \
  0x63f5973c,0x63f59777,0x63f5971b,0x63f57aea,0x63f57b03,0x63f896a0,0x63f896c8 \
  0x63a003b0,0x639efc18,0x639efcbc,0x63bee8bc,0x63bee8d0,0x63bee8f4
```

```python
import sys, struct
F=sys.argv[1]; B=0x635c6000
d=open(F,'rb').read(); N=len(d)
T=[int(x,0) for x in sys.argv[2].split(',')]   # absolute value targets (strings)
E=[int(x,0) for x in sys.argv[3].split(',')]   # code entry targets
h=lambda o: d[o]|(d[o+1]<<8)
res={t:[] for t in T}
# data words (aligned and unaligned) equal to target or target|1
for t in T+E:
    for v in (t, t|1):
        p=struct.pack('<I',v); i=d.find(p)
        while i>=0:
            res.setdefault(t,[]).append(('word',hex(B+i),hex(v))); i=d.find(p,i+1)
# PIC: LDR rd,[pc,#imm] (T1 16-bit or T2 LDR.W literal) followed within 16 bytes by ADD rd,pc
for o in range(0,N-4,2):
    w=h(o); rd=None
    if (w & 0xf800)==0x4800:
        rd=(w>>8)&7; lit=((B+o+4)&~3)+(w&0xff)*4; ln=2
    elif w==0xf8df or w==0xf85f:
        w2=h(o+2); rd=w2>>12; imm=w2&0xfff
        lit=((B+o+4)&~3)+(imm if w==0xf8df else -imm); ln=4
    if rd is None: continue
    lo=lit-B
    if not (0<=lo<=N-4): continue
    val=struct.unpack_from('<I',d,lo)[0]
    for k in range(o+ln,min(o+ln+16,N-2),2):
        w3=h(k)
        # ADD rd,pc (T1 hi-reg form): 0100 0100 D 1111 ddd
        if (w3 & 0xff78)==0x4478 and (((w3>>7)&1)<<3 | (w3&7))==rd:
            r=(val+B+k+4)&0xffffffff
            for t in T:
                if r==t: res[t].append(('pic',hex(B+o),hex(B+k)))
            break
# MOVW/MOVT pairs (T3 MOVW / T1 MOVT), any register, within 32 bytes
def imm16(o):
    w1=h(o); w2=h(o+2)
    return ((w1&0xf)<<12)|(((w1>>10)&1)<<11)|(((w2>>12)&7)<<8)|(w2&0xff), (w2>>8)&0xf
movw=[];movt={}
for o in range(0,N-4,2):
    w1=h(o); w2=h(o+2)
    if (w1&0xfbf0)==0xf240 and not (w2&0x8000):
        movw.append((o,)+imm16(o))
    elif (w1&0xfbf0)==0xf2c0 and not (w2&0x8000):
        movt.setdefault(o,imm16(o))
for t in T:
    for o,v,rd in movw:
        if v!=(t&0xffff): continue
        for k in range(o-32,o+36,2):
            if k in movt and movt[k]==((t>>16),rd): res[t].append(('movw/movt',hex(B+o),hex(B+k)))
# BL / B.W (T4) encodings targeting entries
def bl_target(o):
    w1=h(o); w2=h(o+2)
    if (w1&0xf800)!=0xf000: return None
    op=w2&0xd000
    if op not in (0xd000,0x9000,0xc000): return None
    S=(w1>>10)&1; J1=(w2>>13)&1; J2=(w2>>11)&1
    I1=1-(J1^S); I2=1-(J2^S)
    off=(S<<24)|(I1<<23)|(I2<<22)|((w1&0x3ff)<<12)|((w2&0x7ff)<<1)
    if S: off-=1<<25
    a=B+o+4+off
    if op==0xc000: a&=~3
    return {0xd000:'bl',0x9000:'b.w',0xc000:'blx'}[op],a
for o in range(0,N-4,2):
    r=bl_target(o)
    if r and r[1] in E: res.setdefault(r[1],[]).append((r[0],hex(B+o)))
for t in T+E:
    print(hex(t), res.get(t))
```

## Receipts

- Replay: two runs on the same image produced identical stdout, 91 lines ending `cases 90`, SHA-256 `2ab4b1948a802a320fb19edcfd500c5b21005b07381d2aad1c12c45aaf5dbce1`.
- Reference scan: two runs produced identical stdout, SHA-256 `c9be22abdb447311bf8bfc60aa6f56120807a01bea103c73b2d887242a895fe6`. Output: each tagged string resolves only at the PIC pairs cited above; entries 0x63a003b0 (B.W 0x63a009ae), 0x639efc18 (BL 0x63d668ca), 0x639efcbc (BL 0x63d668ee, 0x63d66902), 0x63bee8bc (B.W 0x63dc798c), 0x63bee8d0 (B.W 0x63dc797e), 0x63bee8f4 (BL 0x63dc795e, 0x63dc7974); no data word for any string or entry.

## Assumptions

- The image is loaded unmodified at 0x635c6000, so the GOT words read at 0x645a5c94, 0x645a8e3c, 0x645a7c44, 0x645ab700 and 0x645a8070 hold their file values at run time (the same assumption E0776 makes for its GOT table). If those words are relocated or rewritten at run time, the stored values change but the control flow does not.
- Object and request contents are private constructed inputs; ring indices were tested only in 0..2 (an index above 2 with count at most 2 would store outside the three slots and is not covered).

## Not established

What ZDL, ZNR and SET_DIAG_MODE stand for beyond their string text; what 0x6393ff0c, 0x63cc993a, 0x63cdd10a, 0x63d664f4, 0x63c01d7c and 0x63d691f6 do; the code after those callees in 0x63bee8d0, 0x639efc18 and 0x63a003b0; what the image words stored at +0x104/+0x108 point to; the code in 0x639ef890 and 0x639efa1c around the 0x63f57a8e report; the meaning of mode, func, the +0xf0 value and the ring slots; the callers' arguments; physical or camera-side effects. Function boundaries are taken from the entries the BL/B.W scan reaches, not from symbols.
