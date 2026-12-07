# E2220 — Four-channel calibration coefficient interpolation

The stock routine at `0x6398a1de` builds two four-byte output banks. Each lane contains a signed calibration coefficient and its paired unsigned level. A mode argument of 3 selects coefficient columns 38–41. Every other mode argument selects columns 8–11. The calibration table pointer and override record resolve through the same stock slots previously measured in E2119. The replay prepares private copies of the relevant fields.

| Exact S9R entry | Bytes | Grade | Measured scope |
| --- | ---: | --- | --- |
| `0x6398a1de` | 222 | DECOMPILED | Both four-column groups, parameter passing to the original lane routine, interleaved stores and the optional eight-byte override |
| `0x63d44d06` | 72 | DECOMPILED | Original calibration gate, coefficient saturation to −31…31, unsigned level saturation to 7 and explicit zeroing of both outputs |
| `0x6398970c` | 1184 | DECOMPILED | Complete numerical returns for the eight established columns, both fixed-point interpolation rules, both grid depths and mixed bank presence |
| `0x63983914` | 2866 | LOCATED | The eight selected dispatch entries in the original 58-column table, their signed byte loads and null-bank returns |

E2119 identifies the second entry as a separate indexed path and excludes it from its measurements. The corrected index, earlier evidence and both function ledgers support previous grade UNMAPPED for all four rows.

## How one lane is computed

The caller supplies the destination in r0, the source record in r1 and the column group selector in r3. It passes the level bytes from calibration +0x272…+0x275 to the four original lane calls. If calibration bit 1 at +0x268 is clear, or source word +0x64 is 2 or 3, the native gate disables interpolation. For the other tested source modes and context values 0–5 at source +0x7c, only context 1 enables it. In the disabled cases the helper writes a zero coefficient and level. Once all four lanes have been written, bit 3 at override record +0x13c together with context 1 copies eight raw bytes from calibration +0x2a6 over them. That copy preserves the raw bytes even if they exceed the per-lane clipping limits.

In each selected column, four dimension bytes and a bank pointer array describe the grid. The original signed-byte load uses row-major order. A null bank returns zero. The source provides one lower coordinate and one Q8 interpolation fraction per axis. The original routine adds one to obtain the adjacent coordinate, retaining the lower coordinate for singleton dimensions. The fixtures use valid lower coordinates and both distinct and repeated neighbors. Native code combines the corners in axis order 0, 3 and 1. When the byte at source +0x10c is nonzero it computes a second slice and interpolates along axis 2. Calibration +0x26a selects rounding. If it equals 1 the magnitude of the signed interpolation increment rounds to nearest with half ties away from zero. Otherwise it truncates toward zero. The independent reference uses integer arithmetic on the fixture values and checks every original signed table read in order.

Three grid shapes, four fraction sets (including 0 and 256), both column groups, both rounding rules, both depths, two bank-presence masks and eleven gate configurations give 4,224 completed owner calls per extraction. These contain 16,896 lane returns, 4,608 interpolation returns, 55,296 table returns and 41,472 original signed-byte reads. Of the owner calls, 960 took the final raw override. The checker verifies the exact output stores, destination padding, preserved registers and original return PC. Four further calls with out-of-range context stop at the first diagnostic BL at `0x63987c00`, before any lane output is written. Its continuation, the other 50 table selectors and the source of the outer record are open.

## Reproduction

Both independent stock ILCE-6400 v2.00 extractions contain 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use Unicorn 2.1.4 and Capstone 5.0.9 (Python module 5.0.7). Save the two scripts together, run from the repository root, and supply the two stock image paths and corrected SQLite index.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" ed4af0c6 726e4bd3
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" ed4af0c6 726e4bd3
```

Both receipt files have SHA-256 `b5be73b2ca86665931453a78925338ecccf9d6b28768503a1c7298e072a514b1`.

### verify.py

```python
"""Replay the original four-lane calibration coefficient path on stock image bytes."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, PAIR, GATE, MIX, CELL = 0x6398a1de, 0x63d44d06, 0x63987b90, 0x6398970c, 0x63983914
CAL, OVERRIDE = 0x64335c58, 0x6441d848
TRUNC, ROUND = 0x63d44aa4, 0x63d44ab6
OUT, SRC, GRID, PTRS, BANK, STACK, END = (0x21000000+i*4096 for i in range(7))
SP = STACK+0x800
MASK = 0xffffffff
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((OWNER,0x6398a2b0), (PAIR,0x63d44d4e), (GATE,0x63987bb6),
        (0x63987be4,0x63987bee), (0x63987bf4,0x63987bfc), (0x63987c04,0x63987c18),
        (MIX,0x63989ba2), (CELL,0x6398392e), (0x63983be2,0x63983c82),
        (0x63984032,0x639840da), (0x63984374,0x63984384),
        (0x639843ec,0x639843fc), (TRUNC,0x63d44ae2))
CONSTANT = ((0x6398a2b0,0x6398a2bc),(0x63987bb6,0x63987bc6),
            (0x63987bee,0x63987bf4),(0x63987c18,0x63987c28),(0x63989ba4,0x63989bac),
            (0x6398392e,0x639839a2),(0x63984334,0x63984338),(0x645a99a8,0x645a99ac),
            (0x645acd50,0x645acd54))
SELECTORS = (8,9,10,11,38,39,40,41)


def stock(file):
    if not __debug__:
        raise RuntimeError("Enable assertions")
    image = Path(file).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def lerp(a,b,t,rounded):
    d=(b-a)*t
    return a + (1 if d>=0 else -1)*((abs(d)+(128 if rounded else 0))//256)


def reference(values,dims,start,frac,more,rounded):
    def at(levels):
        ix=[min(v+d,n-1) for v,d,n in zip(start,levels,dims,strict=True)]
        return values[((ix[0]*dims[1]+ix[1])*dims[2]+ix[2])*dims[3]+ix[3]]
    def sub(z):
        def pair(y,w):
            return lerp(at((0,y,z,w)),at((1,y,z,w)),frac[0],rounded)
        def plane(y):
            return lerp(pair(y,0),pair(y,1),frac[3],rounded)
        return lerp(plane(0),plane(1),frac[1],rounded)
    return lerp(sub(0),sub(1),frac[2],rounded) if more else sub(0)


def replay(image):
    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    ex={page for a,z in CODE for page in range(a&~4095,((z-1)&~4095)+4096,4096)}
    ro={a&~4095 for a,_ in CONSTANT}|{CAL&~4095,OVERRIDE&~4095}
    for page in sorted(ex|ro):
        vm.mem_map(page,4096,uc.UC_PROT_READ|(uc.UC_PROT_EXEC if page in ex else 0))
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (OUT,SRC,GRID,PTRS,BANK,STACK):
        vm.mem_map(page,4096,uc.UC_PROT_READ|(uc.UC_PROT_WRITE if page in (OUT,STACK) else 0))
    counts=Counter()
    trace=[]
    writes=[]
    cell_reads=[]
    previous=None
    def ins(cpu,pc,size,_):
        nonlocal previous
        assert any(a<=pc<pc+size<=z for a,z in CODE),hex(pc)
        previous=pc
        if pc in (PAIR,MIX,CELL,TRUNC,ROUND):
            trace.append((pc,cpu.reg_read(REG[1])))
    def access(cpu,kind,addr,n,value,_):
        if SP-256<=addr<addr+n<=SP+4:
            return
        if kind==uc.UC_MEM_WRITE:
            assert OUT<=addr<addr+n<=OUT+8 and n==1,(hex(addr),n)
            writes.append((addr-OUT,value&255))
            return
        if BANK<=addr<addr+n<=BANK+2048:
            assert n==1
            cell_reads.append(addr)
            return
        permitted=CONSTANT+((SRC,SRC+0x134),(GRID,GRID+16),(PTRS,PTRS+152),
                            (CAL+0x268,CAL+0x276),(CAL+0x2a6,CAL+0x2ae),
                            (OVERRIDE+0x13c,OVERRIDE+0x13d))
        assert any(a<=addr<addr+n<=z for a,z in permitted),(hex(previous),hex(addr),n)
    vm.hook_add(uc.UC_HOOK_CODE,ins)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,access)
    digest=sha256()
    def run(context,group,expect_error=False):
        trace.clear()
        writes.clear()
        cell_reads.clear()
        for i,r in enumerate(REG):
            vm.reg_write(r,0x81600000+i)
        for r,val in zip(REG,(OUT,SRC,0x19,group)):
            vm.reg_write(r,val)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        stop=0x63987c00 if expect_error else END
        vm.emu_start(OWNER|1,stop,count=12000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop
        if expect_error:
            assert previous==0x63987bfa and not writes and not cell_reads
            assert vm.reg_read(REG[1])==context&255
            return
        assert previous==0x6398a2ae and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==[0x81600000+i for i in range(4,12)]
    modes=((0,0,0),(2,0,1),(2,1,0),(2,1,1),(2,2,1),(2,3,1),(2,4,2),(2,4,3),
           (2,4,4),(2,4,5),(0xff,4,1))
    shapes=(((2,3,2,3),(0,1,0,1)),((3,1,2,1),(1,0,0,0)),((1,1,1,1),(0,0,0,0)))
    weights=((0,0,0,0),(256,256,256,256),(17,99,140,209),(128,160,96,64))
    for shape_no,(dims,start) in enumerate(shapes):
        header=bytearray(16)
        header[:4]=bytes(dims)
        pack_into('<I',header,12,PTRS)
        vm.mem_write(GRID,bytes(header))
        samples={}
        for j,sel in enumerate(SELECTORS):
            vals=[((i*i*7+i*37+19+j*31)%256)-128 for i in range(81)]
            samples[sel]=vals
            vm.mem_write(BANK+j*256,bytes(v&255 for v in vals))
        for frac,rounding,more,group,bank_mask in product(weights,(0,1),(0,1),(3,4),(0xff,0x95)):
            selected=SELECTORS[4:] if group==3 else SELECTORS[:4]
            ptrs=bytearray(152)
            for j,sel in enumerate(SELECTORS):
                slot=sel if sel<12 else sel-4
                pack_into('<I',ptrs,slot*4,BANK+j*256 if bank_mask&(1<<j) else 0)
            vm.mem_write(PTRS,bytes(ptrs))
            src=bytearray(0x134)
            pack_into('<I',src,0x130,GRID)
            for i,(v,w) in enumerate(zip(start,frac,strict=True)):
                src[0x8e+4*i]=v
                pack_into('<H',src,0x90+4*i,w)
            src[0x10c]=more
            vm.mem_write(CAL+0x26a,bytes([rounding]))
            gains=(0,6,7,255)
            vm.mem_write(CAL+0x272,bytes(gains))
            raw=bytes((0xe3,0xc4,0x18,0x67,0x24,0xf9,0xfa,0x91))
            vm.mem_write(CAL+0x2a6,raw)
            for gate,mode,context in modes:
                pack_into('<I',src,0x64,mode)
                pack_into('<I',src,0x7c,context)
                vm.mem_write(SRC,bytes(src))
                vm.mem_write(CAL+0x268,bytes([gate]))
                enabled=bool(gate&2 and mode not in (2,3) and context==1)
                for override in (0,8):
                    vm.mem_write(OVERRIDE+0x13c,bytes([override]))
                    vm.mem_write(OUT,bytes([0xa5])*16)
                    run(context,group)
                    pairs=[]
                    expected_reads=[]
                    for lane,sel in enumerate(selected):
                        j=SELECTORS.index(sel)
                        present=bool(bank_mask&(1<<j))
                        v=reference(samples[sel],dims,start,frac,more,rounding) if enabled and present else 0
                        pairs.extend([(lane,max(-31,min(31,v))&255),(lane+4,min(7,gains[lane]) if enabled else 0)])
                        if enabled and present:
                            for z in range(2 if more else 1):
                                for dx,dy,dw in product(range(2),repeat=3):
                                    axes=[min(v+d,n-1) for v,d,n in zip(start,(dx,dy,z,dw),dims,strict=True)]
                                    idx=((axes[0]*dims[1]+axes[1])*dims[2]+axes[2])*dims[3]+axes[3]
                                    expected_reads.append(BANK+j*256+idx)
                    assert cell_reads==expected_reads,(shape_no,frac,enabled,cell_reads[:6],expected_reads[:6])
                    assert [v for p,v in trace if p==PAIR]==[OUT+i for i in range(4,8)]
                    assert [v for p,v in trace if p==MIX]==(list(selected) if enabled else [])
                    assert [v for p,v in trace if p==CELL]==([s for s in selected for _ in range(16 if more else 8)] if enabled else [])
                    nblend=4*(15 if more else 7) if enabled else 0
                    blend=[p for p,_ in trace if p in (ROUND,TRUNC)]
                    assert blend==[ROUND if rounding else TRUNC]*nblend
                    final=pairs+list(enumerate(raw)) if override and context==1 else pairs
                    assert writes==final,(frac,rounding,more,group,mode,context,writes,final)
                    wanted=bytearray([0xa5]*16)
                    for k,v in final:wanted[k]=v
                    assert vm.mem_read(OUT,16)==wanted
                    digest.update(bytes(wanted))
                    counts['owner_returns']+=1
                    counts['pair_returns']+=4
                    counts['mixed_lane_returns']+=4*enabled
                    counts['enabled_owner_returns']+=enabled
                    counts['cell_returns']+=sum(p==CELL for p,_ in trace)
                    counts['signed_table_reads']+=len(cell_reads)
                    counts['raw_override_returns']+=bool(override and context==1)
    # Observe the first original diagnostic boundary with an out-of-range context.
    for context in (6,255,256,0xffffffff):
        vm.mem_write(CAL+0x268,b'\x02')
        vm.mem_write(SRC+0x64,pack('<I',1))
        vm.mem_write(SRC+0x7c,pack('<I',context))
        run(context,3,True)
        counts['diagnostic_stops']+=1
    return {"image_sha256":SHA,"cases":dict(counts),"output_sha256":digest.hexdigest()}


if __name__=='__main__':
    print(json.dumps(replay(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Check indexed entry sizes, native calls, calibration slots and earlier evidence."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, OWNER, PAIR, GATE, MIX, CELL, CAL, OVERRIDE, TRUNC, ROUND, SHA, stock


def check(image_path,index,refs):
    image=stock(image_path)
    word=lambda a:unpack_from('<I',image,a-BASE)[0]
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        ins,=decoder.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return ins.mnemonic,ins.op_str

    # The original four-lane owner resolves the same two packaged calibration
    # records that E2119 identifies independently for shading.
    for pc,literal,offset,slot,record in (
        (0x6398a1ea,0x6398a2b0,0x6398a2b4,0x645a99a8,CAL),
        (0x6398a1ea,0x6398a2b0,0x6398a2b8,0x645acd50,OVERRIDE),
        (0x63987b94,0x63987c18,0x63987c1c,0x645a99a8,CAL),
        (0x63989724,0x63989ba4,0x63989ba8,0x645a99a8,CAL)):
        assert op(pc)[0]=='add' and op(pc)[1].endswith(', pc')
        assert (pc+4+word(literal)+word(offset))&0xffffffff==slot and word(slot)==record
    assert op(0x63987c00)==('bl','#0x6393ff0c')
    assert op(0x6398392a)==('tbh','[pc, r1, lsl #1]')
    for i,pc in zip((8,9,10,11,38,39,40,41),
                     (0x63983be2,0x63983c0a,0x63983c32,0x63983c5a,
                      0x63984032,0x6398405c,0x63984086,0x639840b0),strict=True):
        assert 0x6398392e+2*unpack_from('<H',image,0x6398392e-BASE+2*i)[0]==pc
    sizes={OWNER:222,PAIR:72,MIX:1184,CELL:2866}
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert len(sig['functions'])==58144 and sig['meta']['image_sha256']==SHA
        domains=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,size in sizes.items():
            assert domains.get(va,'9R')=='9R'
            assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(size,'code','prologue')]
        def calls(caller,callee):
            sites=[r[0] for r in db.execute('select site_va from call_edge where caller_va=? and callee_va=? order by site_va',(caller,callee))]
            assert all(op(pc)==('bl',f'#{callee:#x}') for pc in sites)
            return sites
        assert calls(OWNER,PAIR)==[0x6398a1fc,0x6398a20c,0x6398a21c,0x6398a236,0x6398a246,0x6398a256,0x6398a266]
        assert calls(PAIR,GATE)==[0x63d44d1a] and calls(PAIR,MIX)==[0x63d44d24]
        assert len(calls(MIX,CELL))==32 and len(calls(MIX,ROUND))==len(calls(MIX,TRUNC))==15
    for ref in refs:
        for ledger in ('leaf-functions','setting-functions'):
            lines=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/{ledger}.jsonl'],text=True).splitlines()
            assert not any(int(str(json.loads(line)['va']),0) in sizes for line in lines)
        for va in sizes:
            found=subprocess.run(['git','grep','-ilE',f'(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)',ref,'--',
                                  'docs/evidence','docs/avcam-map/shards','docs/map/sources'],capture_output=True,text=True)
            assert found.returncode in (0,1) and not found.stderr
            paths=[line.split(':',1)[1] for line in found.stdout.splitlines()]
            if va==PAIR:
                old='docs/evidence/2119-avcam-active-yc-shading-bank-arithmetic.md'
                assert paths==[old]
                prior=subprocess.check_output(['git','show',f'{ref}:{old}'],text=True)
                assert 'the separate indexed `0x63d44d06` uses a different coefficient path outside this proof' in prior
            else:
                assert not paths
    print('Four exact S9R rows, original calibration and numerical calls, earlier grades checked.')


if __name__=='__main__':
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ['ed4af0c6','726e4bd3'])
```
