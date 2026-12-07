# E2570 — Rounded optical weighting in the original shading bank

Original `CalcLensShdGainAdj` at `0x6398b7d8` called its stock bank child at BL `0x6398ba78` and returned after the child published 128 weighted halfwords. The stock request selected ordinary mode 0 or 1, selector word +0x64 equal to 4, active byte +0x123 set, calibration +0x1d5 clear and +0x26a equal to 1, and a nonnegative signed coefficient byte at +0x13d. Replay starts at the parent prologue and the original BL enters the child prologue. The child reaches the weighted path at `0x63984d6a`, returns into `0x6398ba7c`, and the caller returns to the harness sentinel with the last coefficient in r0. Calibration fields, the caller request, and the coefficient bank object are private staged fixtures. The two stock extractions identify original code and ROM; the staged field combinations establish bounded arithmetic behavior. [E2115](2115-avcam-yc-shading-gains-and-unity-banks.md) · [E2119](2119-avcam-active-yc-shading-bank-arithmetic.md)

## Optical contract

For group `g ∈ {0, 1, 2}`, the stock table at `0x63e209d4` selects banks `2g` and `2g+1`. Each uses its own axis byte and the object’s byte stride. For position `i ∈ [0,31]`, the lookup reads an unsigned halfword indexed by `axis × stride + i`, or yields 4096 for a null pointer. The two halfwords and unity 4096 form a three-value vector. The stock table at `0x63f2c0dd` selects its channel order using rows `(0,2,2,1)`, `(2,1,1,0)` and `(1,0,0,2)`. For each channel let `c` be the selected halfword and `w` its calibration byte at +0x42a through +0x42d. The independent oracle computes

```text
factor = (4096 + floor((c − 4096) × w / 128)) mod 65536
output = min(16383, factor)
```

The stock code shifts the two’s-complement product logically. For negative products, logical shift adds a multiple of 65536 relative to the signed floor, which vanishes when narrowed to a halfword. The original applies the rounded Q12 helper at `0x63d44cea` with factors `(4096, factor)`. This operand choice produces an integral quotient, so rounding adds no visible increment in this route. The observed helper PC and both arguments distinguish this path from [E2119](2119-avcam-active-yc-shading-bank-arithmetic.md)’s weighted truncating route. The parent writes four gain bytes at destination +0x100 through +0x103 before the BL. The child leaves those bytes intact and publishes the four banks in interleaved channel order, at byte offset `64 × channel + 2 × i`. [E2107](2107-avcam-yc-shading-coefficient-bank-lookups.md) · [E2119](2119-avcam-active-yc-shading-bank-arithmetic.md)

Per extraction, 192 fixtures cross three group permutations, zero or positive stride, distinct pairs of weights and axes, all four paired-bank presence combinations, signed-byte endpoints 0 and 127 and the two caller mode variants. The readable banks each hold 256 halfwords and every selected index fits. The fixtures produce 24,576 child halfword writes, 6,144 selected variable reads, 2,888 negative products, 864 wrapped factors, 1,864 saturated outputs and 6,396 non-unity outputs. The observer checks exact helper order and arguments, absence of reads from the precomputed banks, exact ordered stores, writes confined to the declared output and stack windows, child register and stack restoration across the stock BL, and both native epilogues. The hook-free controls use a separate VM for the same 192 fixtures and compare final PC, r0, callee-saved registers, SP, complete destination pages, staged inputs and stack canaries. Original ROM is loaded from the hash-checked image and only specified fixture bytes are overlaid by the host. Executable guest memory is limited to declared stock pages, and the instruction budget is 25,000 per fixture.

## Grade scope

Keep the existing `DECOMPILED` grade and zero grade or tag delta. Upstream `3f861ca7` and topic `71a533c0` both carry [E2115](2115-avcam-yc-shading-gains-and-unity-banks.md)’s existing transition of the exact 2,308-byte S9R key from `UNMAPPED` to `DECOMPILED`. [E2155](2155-avcam-s9r-accounting-reconciliation.md) includes its manual booking in the reconciliation. E2119 retained its grade. The address, Thumb alias, decimal equivalents and stock body digest search locate only these prior records and [E2107](2107-avcam-yc-shading-coefficient-bank-lookups.md)’s bank-reader evidence at the pinned refs. The corrected index identifies the child as an exact prologue row and the caller-to-child BL; this packet introduces no grade for the parent, its gain or unity coverage, the E2107 bank reader, or either Q12 helper. The child’s different request and object fields starting at the selector-other-than-four target `0x63985030` still need caller-backed reachability and a numerical oracle. Physical reachability of the staged configurations remains unmeasured. [E2115](2115-avcam-yc-shading-gains-and-unity-banks.md) · [E2155](2155-avcam-s9r-accounting-reconciliation.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in weighted_shading; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `weighted_shading.py` | `156c842bc45d7fc1c67052157c3c346547d9ebf1d2d322072f04ac8fe0c9c722` |

## weighted_shading.py

```python
"""Replay the active rounded weighted optical banks from the stock YC parent."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
PARENT, CALL, AFTER = 0x6398b7d8, 0x6398ba78, 0x6398ba7c
BANK, CLEAR, LOOKUP, ROUND = 0x63984d00, 0x63ab877c, 0x63d44a56, 0x63d44cea
CAL, COEFF, SELECT = 0x64335c58, 0x6441d848, 0x643312f4
PAIR, ROUTE = 0x63e209d4, 0x63f2c0dd
SRC, DST, OBJ, POINTERS, TABLES, STACK, RET = (0x22000000+i*4096 for i in range(7))
SP = STACK+0x800
REG = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13))
CODE = ((PARENT,0x6398ba92),(0x635d9b28,0x635da022),
        (BANK,0x63984e64),(0x63984e98,0x63984eb4),(0x63985b2e,0x63985b34),
        (CLEAR,0x63ab8800),(LOOKUP,0x63d44aa4),(ROUND,0x63d44d02))
STATIC = (0x639855e4,0x639855e8,0x639855ec,0x639855f0,0x639855fc,0x63985600,
          0x645a99a8,0x645acd50,0x645aaed4,CAL,CAL+0x42d,COEFF,SELECT,PAIR,ROUTE)
PERMUTATIONS = ((0,2,2,1),(2,1,1,0),(1,0,0,2))


def sample(bank,index,salt):
    values = (0,1,127,2047,4095,4096,4097,5000,8191,16383,16384,32768,65535)
    return values[(3*bank+index+salt)%len(values)]


class Replay:
    def __init__(self,image,observe):
        self.observe = observe
        self.vm = vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        code = {p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        for page in sorted(code | {v&-4096 for v in STATIC}):
            vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in code else 0))
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        for page in (SRC,OBJ,POINTERS,TABLES):
            vm.mem_map(page,4096,u.UC_PROT_READ)
        for page in (DST,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        if observe:
            vm.hook_add(u.UC_HOOK_CODE,self.code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)
            vm.hook_add(u.UC_HOOK_MEM_READ,self.read)

    def saved(self):
        return tuple(self.vm.reg_read(r) for r in (*REG[4:12],arm.UC_ARM_REG_SP))

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        assert pc not in (0x6398b832,0x6398b8fe,0x6398ba6a),hex(pc)
        nargs = {BANK:2,CLEAR:3,LOOKUP:4,ROUND:2}.get(pc)
        if nargs:
            self.calls.append((pc,*(vm.reg_read(reg) for reg in REG[:nargs])))
        if pc in (CALL,AFTER):
            self.boundary.append((pc,self.saved(),vm.reg_read(REG[0])))
        if pc in (0x63985b30,0x6398ba8e):
            self.epilogues.append(pc)

    def write(self,vm,access,addr,width,value,_):
        if SP-512<=addr<addr+width<=SP:
            return
        assert DST<=addr<addr+width<=DST+0x104
        self.stores.append((addr,width,value&((1<<(8*width))-1)))

    def read(self,vm,access,addr,width,value,_):
        if TABLES<=addr<TABLES+4096:
            self.reads.append((addr,width))
        assert not COEFF+0x10<=addr<COEFF+0x110

    def check(self,group,stride,axes,weights,nullmask,lane,mode,salt):
        vm = self.vm
        src = bytearray(b"\x69"*4096)
        for off,value in ((0x64,4),(0x7c,0),(0x80,mode),(0x130,OBJ)):
            pack_into("<I",src,off,value)
        src[0x122:0x124] = b"\x00\x80"
        obj = bytearray(b"\x6a"*4096)
        obj[4] = stride
        pack_into("<I",obj,0x14,POINTERS)
        pointers = bytearray(b"\x69"*4096)
        tables = bytearray(b"\x39"*4096)
        for bank in range(6):
            pack_into("<I",pointers,4*bank,0 if nullmask>>bank&1 else TABLES+bank*512)
            for i in range(256):
                pack_into("<H",tables,bank*512+2*i,sample(bank,i,salt))
        gains = (0,7,128,255) if mode==0 else (255,0,27,83)
        inputs = {SRC:bytes(src),OBJ:bytes(obj),POINTERS:bytes(pointers),TABLES:bytes(tables),
                  CAL+0x1d5:b"\x00",CAL+0x1fb:b"\x00",CAL+0x1fc:b"\x00",
                  CAL+0x26a:b"\x01",CAL+0x42a:bytes(weights),COEFF+0x13d:bytes((lane,)),
                  SELECT+3:bytes((group,*axes))}
        inputs.update({CAL+0x1cb+2*i+mode:bytes((v,)) for i,v in enumerate(gains)})
        for address,blob in inputs.items():
            vm.mem_write(address,blob)
        vm.mem_write(DST,b"\xa5"*4096)
        vm.mem_write(STACK,b"\x5a"*4096)
        for i,reg in enumerate(REG):
            vm.reg_write(reg,(SRC,DST)[i] if i<2 else 0x57ad0000+i)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        outer = self.saved()

        calls = [(BANK,SRC,DST),(CLEAR,SP-64-376+0x48,0,256)]
        stores = [(DST+0x100+i,1,v) for i,v in enumerate(gains)]
        reads = []
        counts = Counter()
        for i in range(32):
            pair = []
            for side,key in enumerate(axes):
                bank = 2*group+side
                calls.append((LOOKUP,OBJ,bank,key,i))
                offset = key*stride+i
                assert offset<256
                if nullmask>>bank&1:
                    pair.append(4096)
                else:
                    reads.append((TABLES+bank*512+2*offset,2))
                    pair.append(sample(bank,offset,salt))
            pair.append(4096)
            for j,selector in enumerate(PERMUTATIONS[group]):
                # The logical shift and arithmetic floor agree modulo one halfword.
                delta = (pair[selector]-4096)*weights[j]
                raw = 4096+delta//128
                factor = raw%65536
                value = min(16383,factor)
                counts.update(negative_products=int(delta<0),wrapping=int(raw!=factor),
                              saturated=int(factor>16383),weighted_nonunity=int(value!=4096))
                calls.append((ROUND,4096,factor))
                stores.append((DST+64*j+2*i,2,value))
        expected = bytearray(b"\xa5"*4096)
        for address,width,value in stores:
            expected[address-DST:address-DST+width] = value.to_bytes(width,"little")
        self.calls,self.stores,self.reads,self.boundary,self.epilogues = [],[],[],[],[]
        vm.emu_start(PARENT|1,RET,count=25000)
        value = stores[-1][2]
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET
        assert vm.reg_read(REG[0])==value and self.saved()==outer
        assert vm.mem_read(DST,4096)==expected
        assert all(vm.mem_read(address,len(blob))==blob for address,blob in inputs.items())
        assert vm.mem_read(SP,64)==vm.mem_read(STACK,64)==b"\x5a"*64
        if self.observe:
            assert self.boundary==[(CALL,self.boundary[0][1],SRC),(AFTER,self.boundary[0][1],value)]
            assert self.boundary[0][1][-1]==SP-64
            assert self.epilogues==[0x63985b30,0x6398ba8e]
            assert self.calls==calls and self.stores==stores and self.reads==reads
        return sha256(expected).hexdigest(),value,dict(counts),len(reads)


def verify(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    index_digest = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,size in ((BANK,2308),(PARENT,786)):
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[(size,"code","prologue")]
        assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(CALL,)).fetchall()==[(PARENT,BANK,"bl")]
    assert unpack_from("<6I",image,PAIR-BASE)==tuple(range(6))
    assert tuple(image[ROUTE-BASE:ROUTE-BASE+12])==sum(PERMUTATIONS,())
    observed,control = (Replay(image,observe) for observe in (True,False))
    rows = []
    counts = Counter()
    for group,(stride,axes),weights,mask,lane,(mode,salt) in product(
        range(3),((0,(2,5)),(9,(3,6))),((0,128,255,1),(255,67,13,129)),
        range(4),(0,127),((0,0),(1,1))
    ):
        nullmask = mask<<(2*group)
        case = (group,stride,axes,weights,nullmask,lane,mode,salt)
        result = observed.check(*case)
        assert control.check(*case)==result
        rows.append((case,result))
        counts.update(result[2])
        counts.update(native_parent_returns=1,native_child_returns_observed=1,hook_free_parent_returns=1,
                      parent_gain_stores_observed=4,child_bank_stores_observed=128,
                      weighted_pair_reads_observed=result[3],rounded_helper_calls_observed=128)
    return {"image_sha256":IMAGE_SHA256,"index_sha256":index_digest,
            "bank_body_sha256":sha256(image[BANK-BASE:BANK-BASE+2308]).hexdigest(),
            "counts":dict(counts),"case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    image_path,index_path = sys.argv[1:]
    print(json.dumps(verify(Path(image_path).read_bytes(),index_path),indent=2,sort_keys=True))
```
