# E2515 — Four-knot YC calibration record composition

The caller at `0x63948b4a` supplies the output record and a calibration request, then executes its original BL at `0x63948b4e` into `0x63d40daa`. That function composes the record in two steps. It calls `0x6394888c` to initialize six word fields and transfers control to `0x63948a2c` to select and publish nine interpolated fields. The second callee returns to the original caller at `0x63948b52`. The last interpolated byte, zero-extended, is also the return value.

The six initializer stores go to +0x0c, +0x98, +0x94, +0x34, +0x3c and +0x40. The first three extract individual flag bits. The other three select calibration bytes using two request words. The four-knot child uses the halfword request key at +0xe2. Its nine outputs go to +0x20, +0x4c, +0x50, +0x54, +0x58, +0x5c, +0x60, +0x30 and +0x2c, in that order. The original routines publish 32-bit words even where the source table and result are bytes or halfwords. [E2514](2514-avcam-yc-byte-and-halfword-calibration-interpolators.md) verifies the signed 32-bit multiply-add, rounding and final width of the two scalar interpolators.

The constructed calibration banks vary the two request words at +0xd0 and +0xd4 independently of the final selector byte at +0xe0. They cover selector zero and three distinct nonzero selector combinations, table indices 244–251, high flag bits, both knot directions, both signs of slope, exact ties and numerator wrap. Each extraction executes 704 cases with hooks and repeats all 704 without hooks. Every case checks the full 164-byte destination, preserved source request and calibration bank, native return, SP and r4–r11. The observed cases check 10,560 ordered word stores and all eight instructions in the composer. Earlier fixtures exposed that, for a descending axis, an exact half-step uses the lower-key anchor. The independent model sorts the axis and its ordinates together before applying that rule.

## Separate aperture-gain window

The stock sharpening caller also invokes `0x6399ec98`. In a distinct suffix beginning at `0x6399ef7a`, three halfwords and an incoming gain produce a four-factor product. Adding 2²⁰ before shifting right by 21 rounds the scaled product. The routine stores its low word. In 1,296 constructed cases per extraction and mode the verifier checks that word, neighboring bytes and the three outgoing arguments at `0x6399efa8`. It stops before the next adjustment. The dispatch, adjustment and owner return remain outside this window.

## Ownership

The corrected index has one 32-byte S9R composer key at `0x63d40daa`. Its native body is 22 bytes and ends before `0x63d40dc0`. The next eight bytes are another routine, followed by the two-byte leading subtraction of a third one. At `2ed05404` and `81bd2485` the ledger, manual shard notes and source citations reference the composer as a callee or an incoming call site. The native and indexed body digests and the normalized odd/even addresses identify no previous grade for this eight-instruction body. It moves from **UNMAPPED to SPEC_READY** for composition of the ordinary four-knot record with valid disjoint buffers and selectors. The two child functions retain their existing grades. Packaged input production and the caller outside the measured BL window remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in yc_compose aperture_gain; do
    python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `yc_compose.py` | `f0586e7c833b0c40bc5194a9630ede8b8268cf4d075c4bf22742bae674fd49f6` |
| `aperture_gain.py` | `37778b909819d2c2e54618f49a81b4f0b9f06c75a152ed049e5be8f50b30c2b7` |

## yc_compose.py

```python
"""Verify the original YC record composition reached through its caller's BL."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

def run(image, index, mode):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    assert u.__version__ == "2.1.4"
    assert mode in ('observed','control')
    raw=Path(image).read_bytes()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA256
    identity=verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        assert db.execute('select size from function where va=0x63d40daa').fetchone()==(32,)
        assert db.execute('select caller_va,callee_va,kind from call_edge where site_va=0x63948b4e').fetchone()==(0x63948b2c,0x63d40daa,'bl')
    base,data=0x635c6000,0x21000000
    bank,request,stack=data,data+0x2000,data+0x5000
    got=0x645a8850
    start,stop=0x63948b4a,0x63948b52
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(base,(len(raw)+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(base,raw)
    vm.mem_map(data,0x6000)
    vm.mem_write(got,struct.pack('<I',bank))
    out=[]
    pcs=set()
    def code(uc,pc,width,user):
        assert any(lo<=pc<pc+width<=hi for lo,hi in (
            (start,stop),(0x63d40d10,0x63d40dc0),(0x6394888c,0x6394896e),
            (0x6394897a,0x63948a12),(0x63948a1e,0x63948b24),(0x635d9da0,0x635da034))),hex(pc)
        pcs.add(pc)
    def memory(uc,access,addr,width,value,user):
        if stack<=addr<stack+0xa4:
            assert access==u.UC_MEM_WRITE and width==4
            out.append((addr-stack,value&0xffffffff))
        elif access==u.UC_MEM_WRITE:
            assert stack-128<=addr<=stack-width
        else:
            assert stack-128<=addr<=stack-width or bank<=addr<=bank+0x1000-width or request<=addr<=request+0x100-width or base<=addr<=base+len(raw)-width,hex(addr)
    if mode=='observed':
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    def interp(key,knots,values):
        if knots[0]>knots[-1]:
            knots,values=knots[::-1],values[::-1]
        if key<=knots[0]: return values[0]
        if key>=knots[-1]: return values[-1]
        lo=next(i for i in range(3) if key<=knots[i+1])
        span=knots[lo+1]-knots[lo]
        left,right,dist=values[lo],values[lo+1],key-knots[lo]
        delta=right-left
        numerator=(dist*delta+(span//2 if delta>0 else -(span//2) if delta else 0))&0xffffffff
        signed=numerator if numerator<0x80000000 else numerator-0x100000000
        return left+(abs(signed)//span)*(1 if signed>=0 else -1)

    fields=[(0x20,0x19c*4+6,1),(0x4c,0x1d0*4+6,1),(0x50,0x1d8*4+2,1),
            (0x54,0x1de*4+6,1),(0x58,0xf3*8+2,2),(0x5c,0xfa*8+2,2),
            (0x60,0x101*8+2,2),(0x30,0xda*8+2,2),(0x2c,0x1a4*4+2,1)]
    digest=sha256()
    cases=0
    for descending,key,profile,selectors in product(
            (False,True), (0,1,2,3,7,8,9,32768,40000,65534,65535), range(8),
            ((0,0,0),(24,3,31),(35,12,75),(51,17,255))):
        direct_sel,curve_sel,last_sel=selectors
        knots=[1,3,9,65535]
        if descending: knots.reverse()
        req=bytearray(0x100)
        struct.pack_into('<2I',req,0xd0,direct_sel,curve_sel)
        req[0xe0]=last_sel
        req[0xe1]=0x9d
        struct.pack_into('<H',req,0xe2,key)
        vm.mem_write(request,bytes(req))
        cal=bytearray(0x1000)
        direct_index=244+profile
        cal[0x66f+curve_sel]=0xb8|profile
        cal[0x70a+curve_sel]=0xf0+profile
        cal[0x610+direct_sel]=direct_index
        cal[0x726+direct_index]=0xd0+profile
        cal[0x736+direct_index]=0xe0+profile
        struct.pack_into('<4H',cal,(0x19d+curve_sel)*8+2,*knots)
        expected=[(0xc,profile&1),(0x98,(profile>>1)&1),(0x94,(profile>>2)&1),
                  (0x34,0xf0+profile),(0x3c,0xd0+profile),(0x40,0xe0+profile)]
        for i,(off,src,width) in enumerate(fields):
            src+=(last_sel if off==0x2c else curve_sel)*(4 if width==1 else 8)
            mask=(1<<(8*width))-1
            values=[mask,profile,mask,0] if (i+profile)%2 else [0,mask,0,mask]
            struct.pack_into('<4'+('B' if width==1 else 'H'),cal,src,*values)
            expected.append((off,interp(key,knots,values)&mask))
        vm.mem_write(bank,bytes(cal))
        vm.mem_write(stack,b'\xcd'*0xa4)
        for reg,val in [(a.UC_ARM_REG_R5,request),(a.UC_ARM_REG_SP,stack),(a.UC_ARM_REG_CPSR,0x33)]:
            vm.reg_write(reg,val)
        preserved={getattr(a,f'UC_ARM_REG_R{i}'):0x11223000+i for i in range(4,12) if i!=5}
        for reg,val in preserved.items():
            vm.reg_write(reg,val)
        out.clear()
        vm.emu_start(start|1,stop,count=3000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop
        assert vm.reg_read(a.UC_ARM_REG_SP)==stack and vm.reg_read(a.UC_ARM_REG_R5)==request
        assert all(vm.reg_read(reg)==val for reg,val in preserved.items())
        assert vm.mem_read(request,len(req))==req and vm.mem_read(bank,len(cal))==cal
        assert vm.reg_read(a.UC_ARM_REG_R0)==expected[-1][1],(descending,key,profile,vm.reg_read(a.UC_ARM_REG_R0),out,expected)
        wanted=bytearray(b'\xcd'*0xa4)
        for off,value in expected: struct.pack_into('<I',wanted,off,value)
        actual=vm.mem_read(stack,0xa4)
        assert actual==wanted,(descending,key,profile,actual.hex(),wanted.hex())
        if mode=='observed': assert out==expected,(out,expected)
        digest.update(actual)
        cases+=1
    if mode=='observed':
        assert pcs.intersection(range(0x63d40daa,0x63d40dc0))=={
            0x63d40daa,0x63d40dac,0x63d40dae,0x63d40db0,
            0x63d40db4,0x63d40db6,0x63d40db8,0x63d40dbc}
    return dict(cases=cases,digest=digest.hexdigest(),mode=mode,pcs=len(pcs),index=identity)

if __name__ == "__main__":
    result = {mode: run(*sys.argv[1:], mode) for mode in ("observed","control")}
    assert result["observed"]["digest"] == result["control"]["digest"]
    print(json.dumps(result, indent=2, sort_keys=True))
```

## aperture_gain.py

```python
"""Verify the original four-factor aperture-gain publication suffix."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import struct
import sys

import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

def run(image, index, mode):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    assert u.__version__ == "2.1.4"
    assert mode in ('observed', 'control')
    raw = Path(image).read_bytes()
    assert len(raw) == 16674456 and sha256(raw).hexdigest() == IMAGE_SHA256
    identity = verify_index(index)
    base, data, entry, stop = 0x635c6000, 0x21000000, 0x6399ef7a, 0x6399efa8
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    vm.mem_map(base,(len(raw)+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(base,raw)
    vm.mem_map(data,4096)
    pcs, writes = set(), []
    def code(uc, pc, length, user):
        assert entry <= pc < pc+length <= stop
        pcs.add(pc)
    def memory(uc, access, address, width, value, user):
        assert (access,address,width) == (u.UC_MEM_WRITE,data+4,4)
        writes.append(value & 0xffffffff)
    if mode == 'observed':
        vm.hook_add(u.UC_HOOK_CODE,code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    digest = sha256()
    cases = 0
    for x,y,z,gain in product([0,1,511,1024,32768,65535],repeat=4):
        assert 0 <= gain <= 65535
        vm.mem_write(data,b'\xcd'*12)
        for reg,value in ((a.UC_ARM_REG_R0,x),(a.UC_ARM_REG_SB,y),
                          (a.UC_ARM_REG_SL,z),(a.UC_ARM_REG_R7,gain),
                          (a.UC_ARM_REG_R6,data+4),(a.UC_ARM_REG_R5,data+0x100)):
            vm.reg_write(reg,value)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        writes.clear()
        vm.emu_start(entry|1,stop,count=32)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop
        whole,remainder=divmod(x*y*z*gain,1<<21)
        expected=(whole+(remainder>=1<<20))&0xffffffff
        actual=struct.pack('<I',expected)
        assert vm.mem_read(data,12)==b'\xcd'*4+actual+b'\xcd'*4
        assert vm.reg_read(a.UC_ARM_REG_R0)==data+4
        assert vm.reg_read(a.UC_ARM_REG_R1)==data+0x100
        assert vm.reg_read(a.UC_ARM_REG_R2)==0
        if mode=='observed':
            assert writes==[expected]
        digest.update(actual)
        cases+=1
    return dict(cases=cases, result=digest.hexdigest(), index=identity,
                          mode=mode, instruction_starts=len(pcs))

if __name__ == "__main__":
    result = {mode: run(*sys.argv[1:], mode) for mode in ("observed", "control")}
    assert result["observed"]["result"] == result["control"]["result"]
    print(json.dumps(result, indent=2, sort_keys=True))
```
