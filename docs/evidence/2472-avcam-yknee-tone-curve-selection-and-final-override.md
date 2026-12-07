# E2472 — YKNEE tone-curve selection and final override

Stock function `0x63bc84d4` selects a tone-curve row, publishes its selector, interpolates a byte, and applies an optional final override. Both original call sites returned to the next instruction across every reachable selector code. This advances one 452-byte S9R function from **DECOMPILED to SPEC_READY**.

## Entry and result

Both original BL instructions at `0x63bc870c` and `0x63bc874c` in worker `0x63bc8698` execute and enter `0x63bc84d4`. Replay prepares the arguments at each BL and checks the genuine link register and the native return to the following instruction. At entry, r0 points to the photo input record, r1 selects the marker route, r2 supplies the unsigned 32-bit query, and r3 supplies style. The low bytes of the first two incoming stack words are classifier and flag. The third word is a nonzero test on the default route. The original worker loads the query with LDRH at 0x63bc86b4 or 0x63bc86ba and moves it to r2 at both sites. The verifier stages the register and stack arguments at the BL. Two separate direct-entry controls exercise queries beyond the caller's u16 range. Earlier argument production and later caller processing remain outside the replay.

The classifier at `0x63dba9b6` admits record word +0x2d8 values 1–3. Otherwise its zero result reaches the final override directly, bypassing selection, publication and interpolation. On the active route, exact-one bytes at calibration bank +0x1a4, +0x1a6 and +0x1a8 substitute the following byte for style, classifier and flag, respectively. A nonzero marker then selects from the packaged 36-entry style table at `0x63e434c8`, with code zero for style above 35. The zero-marker classifier gives precedence to classifier 31 (code 3). Styles 0, 22 and 24–29 select zero, 21 selects 10, and 30 selects 13. Style 20 selects 9 for classifiers 32 and 38–41, otherwise 8. Other styles choose 1 for that classifier set, then 2 when the third stack word is nonzero and the flag equals 1, otherwise zero.

The selected code is published at `0x6416e348 + 0x614` before row evaluation. The verified branch table routes codes 0–14 to these six-byte rows in order. B is the bank at `0x64333ef8` and C the curve table at `0x644219c8`. Offsets below are hexadecimal.

| Code | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 |
| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |
| Row | B+00 | B+06 | B+0c | B+24 | C+0c | C+12 | C+18 | C+1e | B+12 | B+18 | C+00 | C+06 | C+24 | B+49c | B+4b6 |

The packaged selector and all classifier outputs are bounded by 14. The decoded defensive out-of-range arm prepares a zero row. With a selected row, the first two little-endian halfwords are knots. The next two bytes are the lower ordinate and increment. The upper ordinate is the low byte of their sum, capped at 15. The native E2403 call at `0x63bc8666` takes these knots and ordinates with the original query. The oracle checks endpoint precedence and the signed, truncated division of the biased interior product. Interior is reachable only when the two u16 knots are strictly ordered, so its span is nonzero and fits u16. At `0x63bc866a` the owner keeps the low result byte.

The final byte load at `0x63bc8670` resolves through the original GOT to `0x6449ab38`. If bit 7 is clear, the owner returns the intermediate byte (zero on bypass). If bit 7 is set, the owner returns bits 0–6, including a forced zero for value 0x80. This rule applies equally to both original BL sites.

## Arithmetic boundary checks

Let x be the query, L and H the unsigned halfword knots, A the lower byte and B the capped upper byte. If x ≤ L, use A. If x > L and x ≥ H, use B. These tests resolve equal and reversed knots without division. In the remaining interior case set S = H − L and interpret the low 32 bits of `(x − L) × low16(B − A) + floor(S / 2)` as a signed numerator. The scalar divides by S, truncating toward zero. The owner takes the low byte of A plus the quotient.

For knots 0 and 65,535, A = 8 and increment 250, the upper byte wraps to 2. At query 65,534 the signed numerator is −491,509. The intermediate is 1. Override bytes 0x7f, 0x80 and 0x81 then yield 1, 0 and 1, respectively. All 256 override values are tested on both the active route and the bypass. The zero-marker fixtures vary each selector substitution independently with enable values 0, 1, 2 and 255. Nonzero upper bytes in the classifier and flag stack words and a third word of 0x100 distinguish byte tests from the full-word condition.

## Evidence and grade

Each extraction produced 4,736 native returns per original BL and two direct full-width controls, or 9,474 returns. A separate emulator instance reproduced all 9,474 final returns and publication bytes with the observation hooks removed. The instrumented run verifies the selector store before entry to the scalar, all five scalar arguments, the intermediate value, bounded non-stack writes, neighbor canaries, SP and the saved registers. The independent model takes each row directly from its declared fixture tuple or the hash-checked input file.

An initial model assigned selector 3 to the wrong table. The original code loads bank +0x24. A later zero-marker case exposed a Unicorn 2.1.4 observation error after a conditional load. It skipped the comparison at `0x63bc8530` and reported selector 3 where the independent model expected 2. The instrumented run uses the E0657 Thumb ITSTATE correction during memory observation. The separate hook-free run verifies the final bytes for the same cases without that correction.

All 15 packaged rows, the six substitution control bytes and the override byte are zero in this build. Distinct in-memory fixture rows exercise the rest of the arithmetic. The immutable style table and selector branches restrict the reachable codes to 0 through 14. Runtime calibration provenance and physical image response remain open.

Both `dcb07874` and `2ed05404` contain the same E7020 DECOMPILED key. The corrected index contains one exact 452-byte owner and no separate odd-address key. E2391 credits the calling worker and E2403 the scalar. The dashboard adds one owner upgrade.

## Reproduction

Save the Python fence as `yknee_return.py` under a temporary directory named by `PACKET`. Place the shared `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in the same directory. From the repository root, use assertion-enabled Python with Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to separately extracted ILCE-6400 v2.00 stock images. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The loader maps them at `0x635c6000`. The full corrected index has logical SHA-256 `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/yknee_return.py" "$IMAGE_A" "$INDEX" > "$PACKET/2472-a.json"
python -B "$PACKET/yknee_return.py" "$IMAGE_B" "$INDEX" > "$PACKET/2472-b.json"
cmp "$PACKET/2472-a.json" "$PACKET/2472-b.json"
```

The two JSON receipts have SHA-256 `8aac594e3246c815f38529c43a1662a2cf7c5ac693973fe1d4e11d7e079ccd7a`.

## yknee_return.py

```python
"""Verify the original YKNEE callee with bounded ARM execution."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
OWNER, SCALAR = 0x63bc84d4, 0x63db833e
SITES = (0x63bc870c, 0x63bc874c)
BANK, CURVE, OVERRIDE, SCORE = 0x64333ef8, 0x644219c8, 0x6449ab38, 0x6416e348
REC, SP = 0x22000000, 0x23000800
REG = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
STYLE_TABLE = (12,) + (0,)*19 + (8,10,11,0,4,5,6,7,0,0,0,0,14,14,14,14)
# Row address by selected code, independently transcribed from the branch targets.
ROWS = (BANK, BANK+6, BANK+12, BANK+36, CURVE+12, CURVE+18,
        CURVE+24, CURVE+30, BANK+18, BANK+24, CURVE, CURVE+6,
        CURVE+36, BANK+0x49c, BANK+0x4b6)
CODE = ((OWNER,0x63bc85b2),(0x63bc85c2,0x63bc8680),
        (SCALAR,0x63db8372),(0x635d9da0,0x635da034),(0x63dba9aa,0x63dba9be),
        *((site,site+4) for site in SITES))


def selected(marker, style, a0, a1, flag):
    if marker:
        return STYLE_TABLE[style] if style < len(STYLE_TABLE) else 0
    special = a0 in (32,38,39,40,41)
    if a0 == 31:
        return 3
    if style in (0,22,24,25,26,27,28,29):
        return 0
    if style == 21:
        return 10
    if style == 30:
        return 13
    if style == 20:
        return 9 if special else 8
    return 1 if special else 2 if a1 and flag == 1 else 0


def scalar(x, lo, hi, low, inc):
    high = min(15, (low+inc) % 256)
    if x <= lo:
        return low
    if x >= hi:
        return high
    span = hi-lo
    n = ((x-lo)*((high-low) % 65536) + span//2) % (1 << 32)
    if n >= 1 << 31:
        n -= 1 << 32
    quotient = (abs(n)//span) * (-1 if n < 0 else 1)
    return (low+quotient) % 256


def replay(raw, instrumented):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    reads = ((0x63bc8680,0x63bc8698),(0x63bc85b2,0x63bc85c1),
             (0x63e434c8,0x63e43558),
             *((slot,slot+4) for slot in (0x645a2554,0x645ac434,0x645a3ee8,0x645a5e70)),
             (BANK,BANK+0x4bc),(CURVE,CURVE+42),(OVERRIDE,OVERRIDE+1),
             (REC+0x2d8,REC+0x2dc),(SP-0x80,SP+12))
    exec_pages = {p for lo,hi in CODE for p in range(lo & ~4095,hi,4096)}
    write_pages = {SCORE & ~4095, SP & ~4095}
    for page in sorted({p for lo,hi in reads for p in range(lo & ~4095,hi,4096)}
                       | exec_pages | write_pages):
        perms = u.UC_PROT_READ
        if page in exec_pages:
            perms |= u.UC_PROT_EXEC
        if page in write_pages:
            perms |= u.UC_PROT_WRITE
        vm.mem_map(page,4096,perms)
        if BASE <= page < BASE+len(raw):
            vm.mem_write(page,raw[page-BASE:page-BASE+4096])

    def instruction(_,pc,size,_user):
        assert any(lo <= pc and pc+size <= hi for lo,hi in CODE), hex(pc)
        trace.append(pc)
        if pc == OWNER:
            assert vm.reg_read(a.UC_ARM_REG_LR) == return_pc | 1
        if pc == SCALAR:
            assert writes == [code]
            assert vm.reg_read(a.UC_ARM_REG_LR) == 0x63bc866b
            assert tuple(vm.reg_read(reg) for reg in REG[:4]) == (x,lo_k,hi_k,low), (case, code, tuple(vm.reg_read(reg) for reg in REG[:4]), (x,lo_k,hi_k,low), [hex(pc) for pc in trace])
            assert vm.mem_read(vm.reg_read(a.UC_ARM_REG_SP),4) == pack("<I",min(15,(low+inc)%256))
        if pc == 0x63bc866c:
            assert vm.reg_read(REG[0]) == intermediate

    def memory(_,access,address,size,value,_user):
        # E0657: Unicorn 2.1.4 may leave stale Thumb IT bits after a hooked
        # conditional load. Restore the architectural state at this hook.
        psr = vm.reg_read(a.UC_ARM_REG_CPSR)
        if psr & 0x0600fc00:
            vm.reg_write(a.UC_ARM_REG_CPSR, psr & ~0x0600fc00)
        if access == u.UC_MEM_READ:
            assert any(lo <= address and address+size <= hi for lo,hi in reads), (hex(address),size)
        elif not SP-0x80 <= address < address+size <= SP:
            assert (address,size) == (SCORE+0x614,1), (hex(address),size)
            writes.append(value)

    if instrumented:
        vm.hook_add(u.UC_HOOK_CODE,instruction)
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE,memory)
    results = sha256()
    counts, codes, pcs, digest = Counter(), Counter(), set(), sha256()
    stock_fields = {addr: raw[addr-BASE:addr-BASE+6].hex() for addr in ROWS}
    fixtures = []
    for mark,style,a0,a1,flag in product((0,1),range(37),(0,31,32,38,39,40,41,42),(0,1),(0,1,2)):
        fixtures.append((2,mark,style,a0,a1,flag,0,150,0,False))
    for mode,mask,over,x in product((0,1,2,3,4),(0,1,2,4,7),(0,127,128,255),(0,100,150,201,65535)):
        fixtures.append((mode,1,31,8,0,0,mask,x,over,False))
    # Calibrated rows for saturation, byte wrap and effective descending ordinates.
    for a0,x in product((43,44,45,46),(99,100,101,149,150,199,200,201,65535)):
        fixtures.append((3,1,0,a0,0,0,0,x,0,False))
    for style,x in product(range(36),(0,1,65535)):
        fixtures.append((1,1,style,0,0,0,0,x,0,True))
    # Extend the original cases with observable controls on the zero-marker route.
    fixtures = [(*case, None, None) for case in fixtures]
    control_cases = (
        (20, 32, 0, 0, 0, 21),       # style changes code 9 to 10
        (20, 32, 0, 0, 1, 31),       # classifier changes 9 to priority code 3
        (1, 0, 0x100, 0, 2, 1),      # flag changes code 0 to 2
    )
    for style, classifier, third, flag_word, control, replacement in control_cases:
        for enable in (0, 1, 2, 255):
            controls = bytearray(6)
            controls[2*control:2*control+2] = bytes((enable, replacement))
            fixtures.append((2,0,style,0x10000 | classifier,third,0x12340000 | flag_word,
                             0,150,0,False,bytes(controls),None))
    for override in range(256):
        for mode in (0, 2):
            fixtures.append((mode,1,0,0,0,0,0,65534,override,False,None,(0,65535,8,250)))
    assert scalar(65534,0,65535,8,250) == 1
    for knots in ((200,100),(150,150)):
        for query in (99,100,149,150,151,199,200,201):
            fixtures.append((2,1,0,0,0,0,0,query,0,False,None,(*knots,4,9)))
    # These two queries are valid owner-register inputs outside the u16 caller load.
    direct_cases = [(2,1,0,0,0,0,0,query,0,False,None,(0,65535,8,250))
                    for query in (0x10000, 0xffffffff)]
    originals = [(BANK,0x4bc),(CURVE,42),(OVERRIDE,1)]
    runs = list(product(SITES, fixtures)) + [(None, case) for case in direct_cases]
    for site, case in runs:
        mode,mark,style,a0,a1,flag,mask,x,over,stock,controls,custom_row = case
        start = OWNER if site is None else site
        return_pc = 0x25000000 if site is None else site+4
        label = "direct" if site is None else hex(site)
        rows = {address: unpack_from("<HHBB", raw, address-BASE) for address in ROWS}
        bank_controls = raw[BANK+0x1a4-BASE:BANK+0x1aa-BASE]
        for address,size in originals:
            vm.mem_write(address,raw[address-BASE:address-BASE+size])
        if not stock:
            for i,address in enumerate(dict.fromkeys(ROWS)):
                lower = 100+i
                rows[address] = (lower,lower+80+i,i%7,2+i%8)
            if a0 in (43,44,45,46):
                row = {43:(0,15),44:(8,40),45:(8,250),46:(15,255)}[a0]
                rows[CURVE+36] = (100,200,*row)
            if custom_row is not None:
                rows[CURVE+36] = custom_row
            for address, fields in rows.items():
                vm.mem_write(address, pack("<HHBB", *fields))
            bank_controls = controls or bytes((mask&1,20,(mask>>1)&1,31,(mask>>2)&1,1))
            vm.mem_write(BANK+0x1a4, bank_controls)
            vm.mem_write(OVERRIDE,bytes((over,)))
        vm.mem_write(REC+0x2d8,pack("<I",mode))
        vm.mem_write(SP-0x80,b"\x59"*(0x80+12))
        vm.mem_write(SP,pack("<III",a0,flag,a1))
        vm.mem_write(SCORE+0x613,b"\x71\x72\x73")
        for reg,value in zip(REG,(REC,mark,x,style,*range(0x54,0x5d))):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x13)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        active = 1 <= mode <= 3
        intermediate, code = 0,None
        if active:
            style_value = bank_controls[1] if bank_controls[0] == 1 else style
            class_value = bank_controls[3] if bank_controls[2] == 1 else a0 & 255
            flag_value = bank_controls[5] if bank_controls[4] == 1 else flag & 255
            code = selected(mark, style_value, class_value, a1, flag_value)
            lo_k,hi_k,low,inc = rows[ROWS[code]]
            intermediate = scalar(x,lo_k,hi_k,low,inc)
        expected = over&127 if over&128 else intermediate
        trace,writes = [],[]
        if site is None:
            vm.reg_write(a.UC_ARM_REG_LR, return_pc | 1)
        vm.emu_start(start | 1, return_pc, count=400)
        assert vm.reg_read(a.UC_ARM_REG_PC) == return_pc
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert vm.mem_read(SP,12)==pack("<III",a0,flag,a1)
        assert all(vm.reg_read(REG[i])==0x50+i for i in range(4,12))
        assert vm.reg_read(REG[0])==expected,(case,code,trace)
        if instrumented:
            assert trace.count(OWNER)==1 and trace.count(SCALAR)==int(active)
            assert writes == ([code] if active else []), (case,writes,code)
        results.update(pack("<IB", vm.reg_read(REG[0]), vm.mem_read(SCORE+0x614,1)[0]))
        assert vm.mem_read(SCORE+0x613,3)==bytes((0x71,code if active else 0x72,0x73))
        counts[f"{label}/{'packaged' if stock else 'fixture'}"]+=1
        if active:
            codes[code]+=1
        pcs.update(trace)
        digest.update(repr((site,case,code,intermediate,expected,trace)).encode())
    assert set(codes)==set(range(15)) and counts["direct/fixture"] == 2
    return dict(returns=counts, selected_codes=codes, result_sha256=results.hexdigest(), instruction_addresses=len(pcs),
                packaged_rows=stock_fields,
                packaged_control=raw[BANK+0x1a4-BASE:BANK+0x1aa-BASE].hex(),
                packaged_override=raw[OVERRIDE-BASE], trace_sha256=digest.hexdigest())


def main(image,index):
    if not __debug__:
        raise RuntimeError("Enable Python assertions")
    assert u.__version__ == "2.1.4"
    raw = Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select va,size from function where va in (?,?)",(OWNER,OWNER|1)).fetchall()==[(OWNER,452)]
        assert db.execute("select site_va,caller_va from call_edge where callee_va=? order by site_va",(OWNER,)).fetchall()==[(s,0x63bc8698) for s in SITES]
        assert db.execute("select callee_va from call_edge where site_va=0x63bc8666").fetchall()==[(SCALAR,)]
    observed = replay(raw, True)
    control = replay(raw, False)
    assert observed["returns"] == control["returns"]
    assert observed["result_sha256"] == control["result_sha256"]
    print(json.dumps(dict(image=IMAGE_SHA256, index=identity, unicorn=u.__version__,
                          hook_free_returns=sum(control["returns"].values()), **observed), indent=2))


if __name__=="__main__":
    main(*sys.argv[1:])
```
