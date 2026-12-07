# E2436 — Calibration flag for white-balance history reduction

Bit 5 of the calibration byte at offset `0x11` selects the weighted white-balance update verified in [E2312](2312-avcam-white-balance-history-and-q8-reduction.md). The stock dispatcher reads the bit, sends the input records to the update when enabled, and passes the working object to the next numerical stage in both cases. The stock reset image has the bit clear.

## Entry and fixture boundaries

The corrected index gives the S9R key `0x63aee5fa` a 308-byte prologue row. Both incoming BLs target `0x63aee5f8`, where the instruction immediately before the indexed prologue loads the context pointer. Two independently replayed caller windows contain the original argument setup and BLs at `0x63aced48` and `0x63d8f512`. With a normal zero selector byte in the prepared context, both enter the stock first numerical child at `0x63aed398`. The verifier checks the working pointers, PC-relative base, saved frame and original return address. It stops before that child's first instruction.

A separate replay begins at `0x63aee64e`, after earlier calculations. The fixture supplies the working registers and saved caller frame. The native instructions resolve the pointer at `0x645a3cb4` to calibration record `0x643349b8`. Seven original bit tests read byte offsets 16, 10, 17, 8, 8, 0 and 17 in that order. The first six tests select their bypass paths. Only the last test varies between enabled and disabled. This evidence does not join the two windows or establish how the calibration record is populated by the camera.

## Observation

The fixtures use three pairs of positive, unsigned sensor sample lanes, two four-sample history weight sets, and optional output enabled or disabled. Each group of four sensor rows has independently specified lane values and positive integral weights. The private calibration fixture supplies ascending Q8 ramp bounds from 0 to 256. Eight tested flag bytes include the stock reset value and variations in neighboring bits.

- With bit 5 clear, the original code skips the history child and the entire 4 KiB destination fixture is preserved.
- With bit 5 set, the original BL at `0x63aee6e2` passes the two working records to `0x63aedabc`. Native execution runs all five Q16 history inserts, writes the history halfword and the three Q8-derived output bytes, and conditionally publishes four intermediate halfwords. The independent integer model checks each write's width, address, value and order, then checks the complete output page.
- Both paths restore the saved registers and SP and pass the working object in r0 to the original tail target `0x63aee26c`. The replay stops at its entry. Its separately established grade belongs to E6027.

Each stock extraction produced 48 enabled and 48 disabled suffix cases, 24 optional publications and 1,488 ordered destination writes. The two original caller-prefix observations are recorded separately. No instruction between the first prefix stop and the suffix start is represented as executed.

The fixed dispatcher key advances from **UNMAPPED to DECOMPILED** for these entry and suffix contracts. A search at upstream `2ed05404` and photographic topic `078f8280` found no prior ledger or manual grade for the fixed or native entry, including their Thumb forms. E2312 uses this dispatcher to identify an incoming call and books the history-reduction child alone. The six other enabled-flag routes, earlier numerical stages and full dispatcher return remain open.

## Reproduction

Save the Python fence as `verify.py` in a temporary directory named by `PACKET`. From the repository root, run with assertions enabled and Unicorn 2.1.4. Use independent 16,674,456-byte ILCE-6400 v2.00 extracts with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The original image base is `0x635c6000`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_A" "$INDEX" > "$PACKET/a.json"
PYTHONPATH=. python -B "$PACKET/verify.py" "$IMAGE_B" "$INDEX" > "$PACKET/b.json"
cmp "$PACKET/a.json" "$PACKET/b.json"
```

The corrected index has SHA-256 `14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd`. The matching receipts have SHA-256 `a83fb5f4561363eb1a3a4749ff7ec7820b6d0d0c82293f05797a91745aeee4e3`.

## Executable verifier

```python
"""Reproduce the two AWB dispatcher entry calls and the optional history-reduction suffix."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack, pack_into, unpack_from
import sys

from tools.research.avcam_leaf_specs import Index
import unicorn as u
from unicorn import arm_const as a

BASE = 0x635c6000
IMAGE_SHA = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
INDEX_SHA = '14b13d2e57f5168716820139561cea87c5f685c61eb2d1189f6690a1fe72b4dd'
NATIVE, KEY, SUFFIX, TAIL = 0x63aee5f8, 0x63aee5fa, 0x63aee64e, 0x63aee26c
FIRST, CHILD, BIT = 0x63aed398, 0x63aedabc, 0x63d8dcce
CAL, SLOT, GOT = 0x643349b8, 0x645a3cb4, 0x645a21e4
DATA, DEST, STACK = 0x25100000, 0x25101000, 0x25102000
SP = STACK + 0x800
OBJ, CONTEXT, BANK = DATA+0x400, DATA+0x480, DATA+0x100
ORIGINAL_LR = 0x63aced4d
R = [getattr(a, f'UC_ARM_REG_R{i}') for i in range(13)]
ROUTES = ((0x63aced3e,0x63aced48), (0x63d8f50c,0x63d8f512))
CALLS = ((0x63aee656,16,4), (0x63aee66a,10,2), (0x63aee67e,17,1),
         (0x63aee692,8,4), (0x63aee6ae,8,3), (0x63aee6c2,0,0), (0x63aee6d6,17,5))
CODE = ((NATIVE,0x63aee60e), (SUFFIX,0x63aee6f0), (BIT,BIT+8), (CHILD,0x63aedc9e),
        (0x63ad699c,0x63ad6a14), (0x63ad6a18,0x63ad6a90), (0x63d9084a,0x63d908f0),
        (0x63d8d77a,0x63d8d788), (0x63d909c6,0x63d90a02), (0x63ac4100,0x63ac412c),
        (0x63ac4160,0x63ac4194), (0x63ac4510,0x63ac45cc), (0x63ac45f6,0x63ac4686),
        (0x63ac478e,0x63ac4816), (0x63ac4822,0x63ac4834), (0x635d9b28,0x635da034),
        *((start,bl+4) for start,bl in ROUTES))
MASK = 0xffffffff

def from_page(raw, page):
    return raw[page-BASE:page-BASE+4096]

def oracle(flag, optional, channels, weights, dest):
    if not flag & 32:
        return []
    stores = []
    def put(offset, width, value):
        stores.append((offset,width,value))
        dest[offset:offset+width] = value.to_bytes(width,'little')
    def insert(lane, sample):
        address = 0x34c+16*lane
        old = unpack_from('<4I',dest,address)
        words = (sample<<16,*old[:3])
        for i in (3,2,1,0):
            put(address+4*i,4,words[i])
        result = (sum(w*k for w,k in zip(words,weights)) + sum(weights)//2)//sum(weights)
        put(address,4,result)
        return ((result+32768)&MASK)>>16
    def q8(v, span=256, top=256):
        return max(0,min(top,(v*top+span//2)//span))
    ch = [insert(i,v) for i,v in enumerate(channels)]
    first = (q8(ch[2]-ch[0])*q8(ch[3]-ch[1])+128)//256
    bw, dw = q8(ch[1]), 256-q8(ch[3])
    fifth = (first*bw*dw+32768)//65536
    tail = insert(4,fifth)
    put(0x39c,2,tail)
    if optional:
        for off,val in ((0x2ee,first),(0x2f2,bw),(0x2f0,dw),(0x2f4,fifth)):
            put(off,2,val)
    for i,val in enumerate((first,dw,bw)):
        put(0x1b7+i,1,q8(val,256,255))
    return stores

def replay(raw):
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {p for lo,hi in (*CODE,(FIRST,FIRST+2),(TAIL,TAIL+2))
             for p in range(lo&~4095,((hi-1)&~4095)+4096,4096)}
    for p in pages | {SLOT&~4095, 0x63f6c000, CAL&~4095}:
        vm.mem_map(p,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if p in pages else 0))
        vm.mem_write(p,from_page(raw,p))
    for p in (DATA,DEST,STACK):
        vm.mem_map(p,4096,u.UC_PROT_READ | (u.UC_PROT_WRITE if p!=DATA else 0))
    pcs, predicates, stores, cal_reads, calls = [], [], [], [], []
    def code(_cpu,pc,width,_):
        assert any(lo<=pc and pc+width<=hi for lo,hi in CODE), hex(pc)
        pcs.append(pc)
        if pc==BIT:
            predicates.append((vm.reg_read(a.UC_ARM_REG_LR)-5,vm.reg_read(R[0]),vm.reg_read(R[1])))
        if pc==CHILD:
            calls.append(tuple(vm.reg_read(r) for r in R[:2]))
    def memory(_cpu,kind,address,width,value,_):
        if kind==u.UC_MEM_WRITE:
            if not (STACK<=address and address+width<=SP):
                assert DEST<=address and address+width<=DEST+4096, hex(address)
                stores.append((address-DEST,width,value&((1<<(8*width))-1)))
        elif vm.reg_read(a.UC_ARM_REG_PC) in (0x63aee654,0x63aee668,0x63aee67c,0x63aee690,0x63aee6ac,0x63aee6c0,0x63aee6d4):
            cal_reads.append((address-CAL,width))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    digest=sha256()
    for start,bl in ROUTES:
        vm.mem_write(DATA,pack('<I',CONTEXT))
        vm.mem_write(CONTEXT,bytes(4))
        vm.reg_write(R[4],DATA)
        vm.reg_write(R[5],OBJ-0x170)
        vm.reg_write(R[6],0x367aa55a)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        pcs.clear()
        vm.emu_start(start|1,FIRST,count=35)
        assert vm.reg_read(a.UC_ARM_REG_PC)==FIRST and KEY in pcs and NATIVE in pcs
        assert vm.reg_read(R[4])==DATA and vm.reg_read(R[5])==OBJ and vm.reg_read(R[6])==GOT
        assert vm.reg_read(a.UC_ARM_REG_LR)==0x63aee60f
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP-16
        assert (vm.reg_read(R[0]),vm.reg_read(R[1]))==(DATA,OBJ)
        saved_r6 = OBJ+0x30 if start==0x63aced3e else 0x367aa55a
        assert unpack_from('<4I',vm.mem_read(SP-16,16))==(DATA,OBJ-0x170,saved_r6,bl+5)
        digest.update(repr((start,pcs)).encode())
    counts={'active':0,'inactive':0,'publishing':0,'output_stores':0}
    samples=((70,80,170,160),(20,220,180,210),(200,230,30,40))
    for flag, optional, channels,weights in product((0,1,4,0x51,32,33,36,0x71),(0,1),samples,((1,0,0,0),(1,3,0,0))):
        config=bytearray(from_page(raw,CAL&~4095))
        base=CAL&4095
        config[base+17]=flag
        pack_into('<8H',config,base+0x240,0,256,0,256,0,256,0,256)
        pack_into('<4B',config,base+0x274,*weights)
        vm.mem_write(CAL&~4095,bytes(config))
        src=bytearray(4096)
        pack_into('<II',src,0,CONTEXT,BANK)
        src[CONTEXT-DATA+3]=optional
        pack_into('<I',src,OBJ-DATA,DATA+0x450)
        pack_into('<I',src,0x450,DEST)
        pack_into('<I',src,OBJ-DATA+8,DEST)
        pack_into('<I',src,OBJ-DATA+0x20,DEST+0x300)
        for group, xi, yi in ((0,0,1),(11,2,3)):
            for j in range(4):
                pack_into('<3H',src,BANK-DATA+8*(0x23+group+j)+4,channels[xi],channels[yi],1+j)
        dest=bytearray([0xa6])*4096
        for lane in range(5):
            pack_into('<4I',dest,0x34c+16*lane,*((50+lane*15+j*3)<<16 for j in range(4)))
        vm.mem_write(DATA,bytes(src))
        vm.mem_write(DEST,bytes(dest))
        vm.mem_write(STACK,b'\xcd'*4096)
        saved=(0x21212121,0x32323232,0x43434343,ORIGINAL_LR)
        vm.mem_write(SP-16,pack('<4I',*saved))
        vm.reg_write(R[4],DATA)
        vm.reg_write(R[5],OBJ)
        vm.reg_write(R[6],GOT)
        vm.reg_write(a.UC_ARM_REG_SP,SP-16)
        pcs.clear(); predicates.clear(); stores.clear(); cal_reads.clear(); calls.clear()
        vm.emu_start(SUFFIX|1,TAIL,count=8000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==TAIL and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(r) for r in (R[4],R[5],R[6],a.UC_ARM_REG_LR))==saved
        assert vm.reg_read(R[0])==OBJ and pcs[-1]==0x63aee6ec
        assert cal_reads==[(offset,1) for _,offset,_ in CALLS]
        assert predicates==[(site,config[base+off],bit) for site,off,bit in CALLS]
        active=bool(flag & 32)
        assert calls==([(DATA,OBJ)] if active else [])
        assert stores==oracle(flag,optional,channels,weights,dest)
        assert bytes(vm.mem_read(DEST,4096))==dest
        assert bytes(vm.mem_read(DATA,4096))==src
        assert bytes(vm.mem_read(STACK,1024))==b'\xcd'*1024
        assert bytes(vm.mem_read(SP,2048))==b'\xcd'*2048
        assert bytes(vm.mem_read(CAL&~4095,4096))==config
        counts['active' if active else 'inactive']+=1
        counts['publishing']+=int(active and optional)
        counts['output_stores']+=len(stores)
        digest.update(repr((flag,optional,channels,weights,predicates,calls,stores,bytes(dest[0x1b7:0x1ba]))).encode())
    return dict(counts=counts,observations_sha256=digest.hexdigest(),original_caller_slices=len(ROUTES))

def main(image,index):
    if not __debug__:
        raise RuntimeError('Assertions must be enabled')
    raw=Path(image).read_bytes()
    idx=Path(index).resolve()
    assert len(raw)==16674456 and sha256(raw).hexdigest()==IMAGE_SHA and sha256(idx.read_bytes()).hexdigest()==INDEX_SHA
    assert u.__version__=='2.1.4'
    word=lambda v: unpack_from('<I',raw,v-BASE)[0]
    assert 0x63aee608+word(0x63aee71c)==GOT and GOT+word(0x63aee720)==SLOT and word(SLOT)==CAL
    assert all(raw[CAL-BASE+o]==0 for _,o,_ in CALLS)
    db=Index(idx)
    assert db.shard(KEY)=='9R' and db.rows[KEY]==(308,'code','prologue')
    assert db.callers[NATIVE]==[(0x63aced48,0x63acec0c),(0x63d8f512,0x63d8f4e6)]
    assert NATIVE not in db.rows
    with sqlite3.connect(idx.as_uri()+'?mode=ro',uri=True) as conn:
        assert conn.execute('select caller_va,callee_va,kind from call_edge where site_va=?',(0x63aee6e2,)).fetchone()==(KEY,CHILD,'bl')
    print(json.dumps(dict(image=IMAGE_SHA,index=INDEX_SHA,**replay(raw)),indent=2))

if __name__=='__main__':
    main(*sys.argv[1:])
```
