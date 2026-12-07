# E2188 — Original split rotation and rectangle delegate composition

The stock `ModuleSplitDecodeCopyRotate` table at address point `0x644ea218` has one Thumb pointer to exact method `0x63c70646`, at slot `0x644ea23c`. The corrected SQLite index assigns the 26-byte method to S9R. It has no indexed incoming direct BL. The packaged method slot authenticates the exact entry. E1935 references this method as a caller and credits its split geometry child separately. This record adds only the wrapper from UNMAPPED to SPEC_READY for the original class and local well-formed geometry record contract.

The wrapper accepts a writable aligned object in r0 and an aligned link in r1. The link contains the pointer at +4 to a separate readable rectangle record. With the packaged class address point at object +0, the original executes the following operations in order.

1. Direct BL at `0x63c7064c` invokes the E1935 helper `0x63c6fc3e`. It copies 124 bytes from object +0x38 to +0x158 and again to +0x1d4, then adjusts the second copy. The word at +0x218 is original +0x7c plus twice the product of the two u16 values at +0x80/+0x82. The halfwords at +0x21c through +0x22e use the original swapped pairs from +0x80 through +0x92. Pairs sourced at +0x88/+0x8a and +0x90/+0x92 round upward to a multiple of 16 before packing.
2. The wrapper reads the original +0x1c slot at `0x644ea234` and executes BLX at `0x63c7065a` to the E1876 rotated rectangle delegate `0x63c704c4`. Both arguments are forwarded intact. The delegate copies 24 bytes from rectangle source +0x44 to object +0x114, then duplicates them at +0xfc. It widens the unsigned object halfword +0x8a to word +0x370 and the unsigned source halfwords +0x58/+0x54 to words +0x134/+0x138.
3. The original saves the first call's r0 in r5 before the delegate and copies r5 back to r0 afterward. Both children return zero in the admitted class and numerical domain. The instruction dataflow establishes which result the wrapper returns, since the two genuine child returns have equal values in the fixtures.

The verifier executes both actual children and the stock RAM copy and alignment helpers. It checks original links, slot read PC and width, arguments, complete return, SP and r4–r11, destination byte multiplicity and identical surrounding bytes. The class pointer remains original throughout. Three positive dimension pairs, four aligned placements and varied source fields distinguish record selection, alignment, u16 extension and copy ordering. All dimensions and derived values fit their storage widths. No alternate class layout or later image pipeline is claimed.

## Reproduction

Save both scripts under `PACKET` and run from the repository root with Python, Capstone, Unicorn and the corrected 58,144-function index. Both independent ILCE-6400 2.00 stock extractions must have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_IMAGE_TWIN" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE_TWIN" "$AVCAM_INDEX"
```

Each image yields 192 complete wrapper returns and 192 original rectangle delegate calls, with 384 native RAM copies and 63,744 checked destination byte writes counted with repeated writes included. Matching receipt SHA-256 is `8556e00caeed3331c535abe84a4f3f4aa084a161fa2ddcf97dc8b98b539fa615`. Membership defaults to merged `75337506`. Both stock images also passed with explicit refs `75337506 a3016969`.

### verify.py

```python
"""Replay the original CopyRotate wrapper and its two authentic delegates."""
from collections import Counter
import hashlib
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA='90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
ENTRY,SPLIT,DELEGATE,COPY,ALIGN=0x63c70646,0x63c6fc3e,0x63c704c4,0x63ab8098,0x63c665a4
VTABLE=0x644ea218
STOP,STACK,OBJECT,LINK,SOURCE=range(0x100000,0x600000,0x100000)
SP=STACK+0x800
R=[getattr(a,f'UC_ARM_REG_R{i}') for i in range(13)]
CODE=((ENTRY,0x63c70660),(SPLIT,0x63c6fcee),(DELEGATE,0x63c7050c),(COPY,0x63ab829c),
      (ALIGN,0x63c665b8),(0x635d9b28,0x635da022),(0x636b4704,0x636b4712),
      (0x636b471c,0x636b472a))


def stock(path):
    image=Path(path).read_bytes()
    assert len(image)==16674456 and hashlib.sha256(image).hexdigest()==SHA
    return image


def replay(image,seed,pad,fields,height):
    obj,src=OBJECT+pad,SOURCE+pad
    initial=bytearray(hashlib.shake_256(pack('<I',seed)).digest(0x398))
    data=bytearray(hashlib.shake_256(pack('<I',seed+4)).digest(0x78))
    pack_into('<I',initial,0,VTABLE)
    pack_into('<I10H',initial,0x7c,1000+seed,*fields)
    assert height==fields[5]
    for off,val in zip((0x54,0x56,0x58,0x5a),
                       (seed*37+1,seed*73+2,0x8000+seed*43,0x4000+seed*17)):
        pack_into('<H',data,off,val)
    expected=initial[:]
    byte_writes=Counter()

    def put(at,chunk):
        expected[at:at+len(chunk)]=chunk
        byte_writes.update(range(at,at+len(chunk)))

    put(0x158,initial[0x38:0xb4])
    put(0x1d4,initial[0x38:0xb4])
    w,h,x,y,w1,h1,x1,y1,w2,h2=fields
    up=lambda k: ((k+15)//16)*16
    extent=1000+seed+2*w*h
    put(0x218,pack('<I10H',extent,h,w,y,x,up(h1),up(w1),y1,x1,up(h2),up(w2)))
    put(0x114,data[0x44:0x5c])
    put(0xfc,data[0x44:0x5c])
    put(0x370,pack('<I',height))
    put(0x134,pack('<I',unpack_from('<H',data,0x58)[0]))
    put(0x138,pack('<I',unpack_from('<H',data,0x54)[0]))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={va&~4095 for lo,hi in CODE for va in range(lo,hi)}
    pages=code_pages|{VTABLE&~4095,0x645a6000}
    for p in pages:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code_pages else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    for p in (LINK,SOURCE):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    for p in (OBJECT,STACK):
        vm.mem_map(p,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_write(OBJECT,b'\xa5'*4096)
    vm.mem_write(obj,bytes(initial))
    vm.mem_write(src,bytes(data))
    vm.mem_write(LINK+4,pack('<I',src))
    for i,reg in enumerate(R[4:12]):
        vm.reg_write(reg,0x74320000+i)
    vm.reg_write(R[0],obj)
    vm.reg_write(R[1],LINK)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
    calls,stops,slot_reads,stores=[],[],[],Counter()
    inputs=((obj,obj+4),(obj+0x38,obj+0xb4),(obj+0x158,obj+0x1d4),
            (obj+0x10c,obj+0x112),(obj+0x114,obj+0x12c),(src+0x44,src+0x5c))
    word_reads={(LINK+4,4),(VTABLE+0x1c,4),(0x636b472c,4),(0x636b4714,4),(0x636b4730,4),(0x636b4718,4),(0x645a68ac,4)}

    def code(m,pc,width,unused):
        if pc==STOP:
            stops.append(pc)
            m.emu_stop()
            return
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        if pc in (SPLIT,DELEGATE,COPY,ALIGN):
            args=tuple(m.reg_read(reg) for reg in R[:3])
            calls.append((pc,args, m.reg_read(a.UC_ARM_REG_LR)))
        if pc==0x63c70650:
            assert m.reg_read(R[0])==0
        if pc==0x63c7065c:
            assert m.reg_read(R[0])==0 and m.reg_read(R[5])==0

    def memory(m,access,address,width,value,unused):
        if SP-160<=address<address+width<=SP:
            return
        if access==u.UC_MEM_READ:
            assert (address,width) in word_reads or any(
                lo<=address<address+width<=hi for lo,hi in inputs),(hex(address),width)
            if address==VTABLE+0x1c:
                slot_reads.append((m.reg_read(a.UC_ARM_REG_PC),address,width))
        else:
            assert obj<=address<address+width<=obj+len(expected)
            stores.update(range(address-obj,address-obj+width))

    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(ENTRY|1,0,count=1800)
    assert stops==[STOP] and vm.reg_read(R[0])==0 and vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(reg) for reg in R[4:12]]==[0x74320000+i for i in range(8)]
    assert [pc for pc,*_ in calls]==[SPLIT,COPY,COPY,ALIGN,ALIGN,ALIGN,ALIGN,DELEGATE]
    assert calls[0][1][:2]==calls[-1][1][:2]==(obj,LINK)
    assert calls[0][2]==0x63c70651 and calls[-1][2]==0x63c7065d
    assert [args for _,args,_ in calls[1:3]]==[(obj+0x158,obj+0x38,124),(obj+0x1d4,obj+0x158,124)]
    assert [args[1:] for _,args,_ in calls[3:7]]==[(x,16) for x in (h1,w1,h2,w2)]
    assert slot_reads==[(0x63c70654,VTABLE+0x1c,4)]
    assert stores==byte_writes and bytes(vm.mem_read(OBJECT,4096))==(
        b'\xa5'*pad+expected+b'\xa5'*(4096-pad-len(initial)))
    assert bytes(vm.mem_read(src,len(data)))==bytes(data) and bytes(vm.mem_read(LINK+4,4))==pack('<I',src)
    return hashlib.sha256(expected).hexdigest(),sum(stores.values())


def main(path):
    image=stock(path)
    results=[]
    for seed in range(1,17):
        for pad in (0,4,12,28):
            for w,h in ((320,240),(1920,1080),(6000,4000)):
                fields=(w,h,3+seed,19+seed,w+seed,h+seed,11+seed,39+seed,w+2*seed,h+2*seed)
                results.append(replay(image,seed,pad,fields,h+seed))
    print(json.dumps(dict(sha256=SHA,entry=hex(ENTRY),native_returns=len(results),
                          native_copy_calls=2*len(results),native_delegate_calls=len(results),
                          output_bytes=sum(n for _,n in results),results=results),
                     sort_keys=True,separators=(',',':')))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```

### membership.py

```python
"""Check the CopyRotate class method row, exact dispatch, and existing credits."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE,DELEGATE,ENTRY,SHA,SPLIT,VTABLE,stock

HEADER,TYPE,NAME=0x644ea210,0x6451fb10,0x63ece222
SLOT=0x644ea23c


def main(path,index,*refs):
    image=stock(path)
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)

    def op(pc):
        insn=next(thumb.disasm(image[pc-BASE:pc-BASE+4],pc))
        return insn.mnemonic,insn.op_str

    def word(pc):
        return unpack_from('<I',image,pc-BASE)[0]

    assert HEADER+8==VTABLE and (word(HEADER),word(HEADER+4),word(TYPE+4))==(0,TYPE,NAME)
    assert image[NAME-BASE:].split(b'\0',1)[0]==b'27ModuleSplitDecodeCopyRotate'
    assert word(SLOT)==ENTRY|1 and word(VTABLE+0x1c)==DELEGATE|1
    assert image.count((ENTRY|1).to_bytes(4,'little'))==1
    instructions={0x63c7064c:('bl',f'#{SPLIT:#x}'),0x63c70650:('ldr','r3, [r4]'),
                  0x63c70654:('ldr','r3, [r3, #0x1c]'),0x63c70656:('mov','r5, r0'),
                  0x63c7065a:('blx','r3'),0x63c7065c:('mov','r0, r5')}
    assert all(op(pc)==insn for pc,insn in instructions.items())
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig['meta']['image_sha256']==SHA and len(sig['functions'])==58144
        own=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        assert all(own.get(va,'9R')=='9R' for va in (ENTRY,SPLIT,DELEGATE))
        for va,size in ((ENTRY,26),(SPLIT,176),(DELEGATE,74)):
            assert db.execute('SELECT size,region,origins FROM function WHERE va=?',(va,)).fetchall()==[
                (size,'code','prologue')]
        assert db.execute('SELECT site_va FROM call_edge WHERE callee_va=?',(ENTRY,)).fetchall()==[]
        assert db.execute('SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?',
                          (0x63c7064c,)).fetchall()==[(ENTRY,SPLIT,'bl')]
    refs=refs or ('75337506',)
    for ref in refs:
        g=subprocess.run(['git','grep','-in',f'{ENTRY:x}',ref,'--','docs/avcam-map','docs/evidence'],
                         text=True,capture_output=True)
        assert g.returncode==0 and not g.stderr
        lines=g.stdout.splitlines()
        assert len(lines)==2 and all('/1935-' in line for line in lines)
        assert f'| `{SPLIT:#x}` | 176 | `{ENTRY:#x}` at `0x63c7064c`' in lines[0]
        assert '(0x63C7064C,0x63C70646,0x63C6FC3E)' in lines[1]
        records=subprocess.check_output(['git','grep','-il',f'{DELEGATE:x}',ref,'--','docs/evidence'],
                                       text=True)
        assert '/1876-' in records
    print(json.dumps(dict(sha256=SHA,shard='S9R',entry=hex(ENTRY),indexed_size=26,
                          packaged_slot=hex(SLOT),orig_delegate=hex(DELEGATE),refs=refs)))


if __name__=='__main__':
    if not __debug__:
        raise RuntimeError('Assertions are required')
    main(*sys.argv[1:])
```
