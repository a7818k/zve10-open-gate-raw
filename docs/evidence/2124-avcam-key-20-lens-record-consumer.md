# E2124 — Key-20 lens presentation cache consumer

The stock ILCE-6400 v2.00 ORIL image contains a separate consumer of the lens cache record studied in E1889, E1981, E1982 and E1986. Propose one S9R function upgrade from UNMAPPED to LOCATED for Thumb entry `0x63ce5a8e`. Retain the T4.5 tag grade. This replay establishes a bounded internal record transfer in the 640-byte indexed owner.

The owner prepares the cache pointer out-slot at `sp+0x1c` and calls the E1982 publisher `0x6383a210` at `0x63ce5b52`. An independent native publisher replay produces two 96-byte records for stock table key 20. The zero payload produces the authored `135mm F2.8 [T4.5] STF`. The matching packed payload produces the formatted `135mm F2.8 STF`. Both have identical first 32 bytes of numerical fields. The consumer replay places one published record at its original cache address or stages a null pointer, then starts at `0x63ce5b56`, the instruction after the publisher call. The adjacent label and fraction outputs occupy distinct private records in the fixture.

| Native window | Observable result |
|---|---|
| `0x63ce5b56–0x63ce5bb4` | With the privately set mode word different from 1, the raw u8 selector at `0x6448b47f` yields class 0 for zero and 3 otherwise. The signed condition compares class with 2. Class 0 writes eight `0xffffffff` words at `r6+0x9c`. Class 3 copies eight cache words from offsets 0 to 28 into that span, or leaves the span untouched if the pointer is null. |
| `0x63ce5bb4–0x63ce5c0c` | A null cache pointer leaves the label output unchanged. With a nonnull pointer, the original helper returns zero directly for a zero mode word or when a nonzero admitted mode yields class 3. This selects the four original LDM/STM blocks, copying all 64 cache bytes at offset `0x20` to `r5+0x88`. The scan of the copied name writes its NUL-inclusive length to `r5+0xc9` and marker 1 to `r5+0xca`. Byte `r5+0xc8` remains untouched in both original label cases. |

The synthetic local gates were `(selector,mode) = (0,0), (1,0), (128,0), (255,2)`, crossed with each original cache record and the null case. The verifier admits exact executable ranges, bounds execution to 700 instructions, checks the ordered cache reads and output stores, preserves the cache, and compares the complete destination page with canaries. Every consumer window reaches the exclusive stop `0x63ce5c0c`. The owner prologue, later paths, the mode-1 getter route and the non-cache label provider are outside this replay. The cached name survives into a second record with its original spelling. Its eventual display or other downstream use remains open.

## Reproduction

Use Python with Capstone and Unicorn and the corrected av-cam SQLite index generated from an independently obtained original `av-cam.bin` of 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the published E1981 verifier as `lens_names.py` and E1982 verifier as `lens_publication.py`, beside this record’s `verify.py` and `membership.py`. Run from the repository root. Membership defaults to merged `14eada64`; pass `14eada64 edccaf55` as the trailing arguments to repeat the integration check when both objects are available.

```sh
PYTHONPATH=. python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
PYTHONPATH=. python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
shasum -a 256 receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each extraction yields 2 original publisher returns and 12 original consumer stops. The matching receipt SHA-256 is `cff276bccd8932d7294cfcd7ab294acbdc1bc635e3f6c12a949fae7b3ef7c99d`. Membership verifies the exact prologue row in the 58,144-function index, deterministic S9R attribution, three original incoming BLs, the owner’s publisher and two local helper call edges, and the PC-relative source operands. The sole prior owner mention on both checked refs is E1986’s incoming-call list for the publisher.

### verify.py

```python
"""Replay the exact stock lens-presentation consumer window."""
import json
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm
from lens_publication import BASE, CACHE, Route, SHA, TABLE_LABEL, stock

ENTRY, STOP = 0x63ce5b56, 0x63ce5c0c
MODE, CLASS = 0x6453964c, 0x6448b47f
CODES = ((ENTRY,0x63ce5bc2),(0x63ce5bd2,STOP),(0x63ce555a,0x63ce556a),
         (0x63ce557a,0x63ce557e),(0x638604f8,0x63860500),
         (0x63860568,0x63860574),(0x6386057c,0x6386058a),(0x6385653c,0x63856544))
STACK, OUT = 0x12000000, 0x13000000
SP, TEXT, NUM = STACK+0x800, OUT+0x100, OUT+0x300
A5 = bytes([0xa5])


def replay(image, source, byte, gate):
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    def page(va):
        return va & ~0xfff
    for va in sorted({page(a) for a,_ in CODES}|{page(MODE),page(CLASS),page(CACHE)}):
        code=any(page(a)==va for a,_ in CODES)
        cpu.mem_map(va,0x1000,u.UC_PROT_READ | (u.UC_PROT_EXEC if code else 0))
        if code:
            cpu.mem_write(va,image[va-BASE:va-BASE+0x1000])
    for va in (STACK,OUT):
        cpu.mem_map(va,0x1000,u.UC_PROT_READ|u.UC_PROT_WRITE)
    cpu.mem_write(MODE,pack('<I',gate))
    cpu.mem_write(CLASS,bytes([byte]))
    cpu.mem_write(CACHE,source or A5*96)
    cpu.mem_write(SP+0x1c,pack('<I',CACHE if source else 0))
    cpu.mem_write(OUT,A5*0x1000)
    cpu.reg_write(arm.UC_ARM_REG_SP,SP)
    cpu.reg_write(arm.UC_ARM_REG_R5,TEXT)
    cpu.reg_write(arm.UC_ARM_REG_R6,NUM)
    trace=[]
    stores=[]
    reads=[]
    def code(_cpu,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODES),hex(pc)
        trace.append(pc)
    def memory(_cpu,kind,va,size,value,_):
        if kind==u.UC_MEM_WRITE:
            if SP-16<=va<va+size<=SP:
                return
            assert (NUM+0x9c<=va<va+size<=NUM+0xbc or TEXT+0x88<=va<va+size<=TEXT+0xc8
                    or TEXT+0xc9<=va<va+size<=TEXT+0xcb),hex(va)
            stores.append((va-OUT,size))
        elif CACHE<=va<CACHE+96:
            reads.append((va-CACHE,size))
    cpu.hook_add(u.UC_HOOK_CODE,code)
    cpu.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    cpu.emu_start(ENTRY|1,STOP,count=700)
    assert cpu.reg_read(arm.UC_ARM_REG_PC)==STOP
    assert cpu.reg_read(arm.UC_ARM_REG_SP)==SP
    out=bytearray(A5*0x1000)
    numeric=(source[:32] if source else None) if byte else bytes([0xff])*32
    expected_stores=[]
    expected_reads=[]
    if numeric is not None:
        out[0x39c:0x3bc]=numeric
        expected_stores.extend((0x39c+n,4) for n in range(0,32,4))
        if byte:
            expected_reads.extend((n,4) for n in range(0,32,4))
    label=None
    if source is not None:
        handoff=source[32:]
        label=handoff.split(bytes(1))[0].decode('ascii')
        out[0x188:0x1c8]=handoff
        out[0x1c9:0x1cb]=bytes([len(label)+1,1])
        expected_stores.extend((0x188+n,4) for n in range(0,64,4))
        expected_stores.extend(((0x1c9,1),(0x1ca,1)))
        expected_reads.extend((32+n,4) for n in range(0,64,4))
    assert stores==expected_stores and reads==expected_reads
    assert bytes(cpu.mem_read(OUT,0x1000))==out
    assert bytes(cpu.mem_read(CACHE,96))==(source or A5*96)
    return [byte,gate,label,len(trace),stores,reads]


def main(path):
    assert __debug__
    image=stock(path)
    vm=Route(image)
    packed=vm.rows[20][2]
    recs=[]
    for raw,want in ((bytes(8),TABLE_LABEL),(packed,b'135mm F2.8 STF')):
        vm.publish(raw,A5*64,0,0)
        rec=bytes(vm.cpu.mem_read(CACHE,96))
        assert rec[32:].split(bytes(1))[0]==want
        recs.append(rec)
    assert recs[0][:32]==recs[1][:32]
    cases=[replay(image,rec,byte,gate) for rec in [*recs,None]
           for byte,gate in ((0,0),(1,0),(0x80,0),(0xff,2))]
    print(json.dumps(dict(image_sha256=SHA,publisher_returns=2,consumer_stops=len(cases),cases=cases),
                     separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(sys.argv[1])
```

### membership.py

```python
"""Authenticate the observed stock window, indexed owner, and pinned history."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, MODE, CLASS, SHA, stock

OWNER=0x63ce5a8e
INCOMING=((0x638d0e70,0x638d0df0),(0x638d0f9e,0x638d0edc),(0x638d1178,0x638d10dc))
OUTGOING=((0x63ce5b52,0x6383a210),(0x63ce5b56,0x63860568),(0x63ce5bb8,0x63ce555a))
PRIOR='docs/evidence/1986-avcam-lens-cache-reuse-and-replacement.md'


def main(path,index,*refs):
    assert __debug__
    image=stock(path)
    decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        insn=next(decoder.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        signals=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
        assert owners.get(OWNER,'9R')=='9R'
        assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(OWNER,)).fetchall()==[
            (640,'code','prologue')]
        assert op(OWNER)[0].startswith('push')
        assert db.execute('SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va',
                          (OWNER,)).fetchall()==[(site,caller,'bl') for site,caller in INCOMING]
        for site,caller,target in [(a,b,OWNER) for a,b in INCOMING]+[(a,OWNER,b) for a,b in OUTGOING]:
            assert op(site)==('bl',f'#{target:#x}')
            assert db.execute('SELECT kind FROM call_edge WHERE site_va=? AND caller_va=? AND callee_va=?',
                              (site,caller,target)).fetchall()==[('bl',)]
    for load,add,expected in ((0x638604f8,0x638604fa,MODE),(0x63860568,0x6386056c,MODE),
                              (0x6385653c,0x6385653e,CLASS)):
        mnemonic,arg=op(load)
        reg,offset=arg.split(', [pc, #')
        assert mnemonic=='ldr' and op(add)==('add',reg+', pc')
        literal=((load+4)&~3)+int(offset[:-1],0)
        assert (unpack_from('<I',image,literal-BASE)[0]+add+4)&0xffffffff==expected
    for pc,expected in {
        0x63ce5b48:('add','r0, sp, #0x1c'),0x63ce5bb4:('ldr','r7, [sp, #0x1c]'),
        0x63ce5b5c:('bgt','#0x63ce5b80'),0x63ce5bc0:('cbz','r0, #0x63ce5bd2'),
        0x63ce5bd2:('add.w','lr, r7, #0x20'),0x63ce5bbc:('add.w','r6, r5, #0x88'),
        0x63ce5c02:('strb.w','r3, [r5, #0xc9]'),0x63ce5c08:('strb.w','r3, [r5, #0xca]'),
    }.items():
        assert op(pc)==expected
    for ref in refs or ('14eada64',):
        hits=subprocess.check_output(['git','grep','-il',f'{OWNER:x}',ref,'--',
                                      'docs/evidence','docs/avcam-map'],text=True).splitlines()
        assert hits==[f'{ref}:{PRIOR}'],hits
        prior=subprocess.check_output(['git','show',f'{ref}:{PRIOR}'],text=True)
        assert '(0x63ce5b52,0x63ce5a8e)' in prior
    print(json.dumps(dict(shard='9R',va=hex(OWNER),image_sha256=SHA,incoming=3,
                          outgoing=3,prior_state='UNMAPPED',refs=refs or ['14eada64'])))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
