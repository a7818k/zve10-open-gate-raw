# E2224 — White-balance coefficient publication and the two RdcWB reports

The two stock strings tagged `CC` in the corrected index describe one white-balance record. The first prints four unsigned coefficient halfwords in R, Gr, Gb, B order. The second prints three unsigned clipping halfwords in R, G, B order. Both use lowercase hexadecimal. The original PC-relative additions resolve the string addresses `0x63f895b5` and `0x63f895df`. No unit for these values has been established.

| Exact S9R entry | Bytes | Grade | Verified scope |
| --- | ---: | --- | --- |
| `0x63dc6e62` | 42 | LOCATED | The caller derives four arguments from one record and invokes the white-balance routine. Its next independent tail remains open. |
| `0x63bece48` | 228 | DECOMPILED | The original routine selects a slot, tests the request and settings gates, transfers seven values and assembles both reports. Enabled and quiet paths were measured separately. |
| `0x63d4188a` | 30 | SPEC_READY | Given an initialized record and a valid index, returns the selected slot if its pointer at +4 is nonzero and returns zero otherwise. |
| `0x63ccddb4` | 92 | SPEC_READY | Widens seven u16 values to seven u32 fields in the destination selected by the original slot. The input bytes and the word between the two groups are preserved in the tested disjoint records. |

## Field selection and transfer

The outer caller passes root-relative addresses +0x9b0, +0x1284, +0x41a0 and +0x41a8. The original owner reads the mode byte at its first argument +0x7c8, selecting index 0 for zero and index 2 otherwise. The selector forms slot = first argument +0x75c +20×index. Both stock selection calls and the shared original pointer getter run unchanged.

Request byte +4 at the third argument and byte +0x10 at the original settings record `0x6433c170` must both be nonzero for the owner to clear and populate a fourteen-byte stack buffer. The original halfword loads read consecutive fields at settings +0xbe…+0xca. If the slot exists, the transfer calls the original setters to write four words at destination +0x10a38…+0x10a44, followed by three words at +0x10a4c…+0x10a54. The original transfer returns the address of the last field in r0. The replay checks the complete private destination page, including the gap at +0x10a48. It gives the slot's two optional callbacks null records, which the original checks and bypasses. The destination is a private fixture. Its physical backing and the production of the settings bytes are outside this evidence.

## Reports and boundaries

Each extraction reproduces 840 complete quiet owner returns into the original wrapper, which then reaches its next tail. Another 120 executions start at the same wrapper, complete the native coefficient transfer, and run the first original format to the local output buffer. Each first-report case also runs a **separate** window at `0x63becefc` on the already verified stack halfwords. It completes the original CLIP formatter. The first formatter's output delivery and return to the second site remain open. Neither window injects a logger return. The checker compares the complete 129-byte native buffer and returned text length with an independent hexadecimal formatting oracle in both windows.

Six direct slot returns exercise indices 0, 1 and 2 with present and absent pointers. Twenty complete direct transfer returns exercise zeros, maxima, distinct mixed-width values and lane-sensitive patterns. The first-report and quiet fixtures also vary mode, slot availability and both reporting gates independently. The four exact functions were previously UNMAPPED. The `CC` tag retains its DECOMPILED grade.

## Reproduction

Use Unicorn 2.1.4, Capstone 5.0.9 (Python module 5.0.7), the corrected 58,144-entry SQLite index, and two independently unpacked ILCE-6400 v2.00 stock images. Both are 16,674,456 bytes at base `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the two Python scripts together. Run from the repository root with assertions enabled.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" ed4af0c6 c3649228
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" ed4af0c6 c3649228
```

The twin receipts have SHA-256 `5b052512e4f6177d91e8662cf332df178f901d8bc8606f41c8d40c790cb432a9`.

### verify.py

```python
"""Replay stock RdcWB field transfer and both bounded numeric report windows."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
WRAPPER, OWNER, SLOT, COPY=0x63dc6e62,0x63bece48,0x63d4188a,0x63ccddb4
MODE, PTR, TOGGLE=0x63d40fb4,0x63cbe090,0x63ccde10
LOGGER, FORMATTED=0x6393ff0c,0x6393ff30
SETTINGS, PIC, WB, CLIP=0x6433c170,0x645a4c00,0x63f895b5,0x63f895df
TEXT=(b"CC: [CC]RdcWB WB R=%x, Gr=%x, Gb=%x, B=%x",b"CC: [CC]RdcWB CLIP R=%x, G=%x, B=%x")
FMT_CODE={0x6393f000,0x63ab7000,0x63ab8000,0x63ab9000,0x63abb000,0x63abc000,
          0x63abd000,0x63abe000,0x63abf000,0x63ac2000,0x63ac4000,0x635d9000}
FMT_DATA={WB&~4095,0x63e39000,0x63e3a000}
LOCALE, INIT=0x643aa2c0,0x6455e6d4
ROOT, RECORD, STACK, END=0x21000000,0x22000000,0x23000000,0x24000000
SP=STACK+0xc00
FRAME=SP-48
OFFSETS=(0x10a38,0x10a3c,0x10a40,0x10a44,0x10a4c,0x10a50,0x10a54)
CONTEXT=ROOT+0x9b0
REG=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
SEED=[0xb0370000+i for i in range(13)]
CODE=((WRAPPER,0x63dc6e88),(OWNER,0x63becf1c),(SLOT,0x63d418a8),
      (MODE,MODE+6),(PTR,PTR+4),(COPY,0x63ccde10),(TOGGLE,0x63ccde2e),
      (0x63ccdd10,0x63ccdd40),(0x63ccdd4c,0x63ccdd70))
CLEAR=0x63ab877c


def stock(file):
    if not __debug__:
        raise RuntimeError('Run with assertions enabled')
    image=Path(file).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    for address,raw in zip((WB,CLIP),TEXT,strict=True):
        assert image[address-BASE:address-BASE+len(raw)+1]==raw+b'\0'
    return image


def replay(image):
    c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    exec_pages={a&~4095 for a,b in CODE}|FMT_CODE
    state_pages={LOCALE&~4095,INIT&~4095}
    for page in sorted(exec_pages|FMT_DATA|state_pages|{PIC&~4095,SETTINGS&~4095}):
        c.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if page in exec_pages else 0)|
                  (u.UC_PROT_WRITE if page in state_pages else 0))
        c.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (ROOT,ROOT+4096,ROOT+16384):
        c.mem_map(page,4096,u.UC_PROT_READ)
    dst_page=(RECORD+OFFSETS[0])&~4095
    c.mem_map(dst_page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    c.mem_map(STACK,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    def putword(a,v):
        c.mem_write(a,pack('<I',v))
    def word(a):
        return unpack_from('<I',c.mem_read(a,4))[0]
    def seed(r0):
        for reg,val in zip(REG,SEED,strict=True):
            c.reg_write(reg,val)
        c.reg_write(REG[0],r0)
        c.reg_write(arm.UC_ARM_REG_SP,SP)
        c.reg_write(arm.UC_ARM_REG_LR,END|1)
    visited=[]
    stores=[]
    coeff_reads=[]
    supplied=[]
    fmt=None
    last=None
    def ins(vm,pc,n,_):
        nonlocal last
        last=pc
        if pc in (WRAPPER,OWNER,SLOT,TOGGLE,COPY,LOGGER,0x63becede,0x63becee2):
            visited.append((pc,*[vm.reg_read(r) for r in REG[:4]]))
        if pc==COPY:
            supplied.append(bytes(vm.mem_read(vm.reg_read(REG[1]),14)))
        if fmt is not None and pc&~4095 in FMT_CODE:
            return
        assert any(a<=pc<pc+n<=b for a,b in CODE) or CLEAR<=pc<0x63ab8894,hex(pc)
    def memory(vm,kind,a,n,v,_):
        if STACK+0x40<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            if fmt is not None and (LOCALE<=a<a+n<=LOCALE+54 or INIT<=a<a+n<=INIT+8):
                return
            assert a-RECORD in OFFSETS and n==4,(hex(last),hex(a),n)
            stores.append((a-RECORD,v&0xffffffff))
            return
        if SETTINGS+0xbe<=a<a+n<=SETTINGS+0xcc:
            assert n==2
            coeff_reads.append(a-SETTINGS)
            return
        private=(CONTEXT+0x7c8,ROOT+0x41a4,SETTINGS+0x10)
        if a in private and n==1:
            return
        for index in (0,1,2):
            slot=CONTEXT+0x75c+20*index
            if a in (slot+4,slot+12,slot+16) and n==4:
                return
        if (a==PIC and n==4) or 0x63becf1c<=a<a+n<=0x63becf2c:
            return
        if fmt is not None and a&~4095 in FMT_CODE|FMT_DATA|state_pages:
            return
        raise AssertionError((hex(last),hex(a),n))
    c.hook_add(u.UC_HOOK_CODE,ins)
    c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    hist=Counter()
    digest=sha256()
    def until(entry,stop):
        c.emu_start(entry|1,stop,count=60000)
        assert c.reg_read(arm.UC_ARM_REG_PC)==stop,(hex(last),hex(stop))
    def frame_text(k,values):
        nonlocal fmt
        fmt=k
        until(0x63becef8 if k==0 else 0x63becefc,FORMATTED)
        call=next(x for x in reversed(visited) if x[0]==LOGGER)
        args=values[:4] if k==0 else values[4:]
        assert call[1:]==((WB if k==0 else CLIP),*args[:3])
        if k==0:assert word(FRAME)==values[3]
        buf=c.reg_read(arm.UC_ARM_REG_SP)
        expected=TEXT[k]%tuple(args)
        assert c.reg_read(REG[0])==len(expected)
        assert bytes(c.mem_read(buf,129))==expected.ljust(129,b'\0'),(k,expected,bytes(c.mem_read(buf,129)))
        digest.update(expected+b'\0')
        fmt=None
    for index,present in product((0,1,2),(False,True)):
        slot=CONTEXT+0x75c+20*index
        putword(slot+4,RECORD if present else 0)
        seed(CONTEXT)
        c.reg_write(REG[1],index)
        until(SLOT,END)
        assert c.reg_read(REG[0])==(slot if present else 0)
        assert c.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [c.reg_read(r) for r in REG[4:12]]==SEED[4:12]
        hist['direct_slot_returns']+=1
    rows=[(0,)*7,(65535,)*7,(1,15,16,255,256,4095,4096),(0x1023,0x4567,0x89ab,0xcdef,7,19,0xfffe)]
    rows += [tuple((i*509+j*4001+i*j*31)&0xffff for j in range(7)) for i in range(0,256,17)]
    for values in rows:
        raw=pack('<7H',*values)
        # Direct coefficient transfer is bounded to private record storage.
        slot=CONTEXT+0x75c
        putword(slot+4,RECORD)
        c.mem_write(SP-512,raw)
        c.mem_write(dst_page,b'\xa5'*4096)
        seed(slot)
        c.reg_write(REG[1],SP-512)
        stores.clear()
        until(COPY,END)
        assert c.reg_read(REG[0])==RECORD+OFFSETS[-1]
        assert stores==list(zip(OFFSETS,values,strict=True))
        assert bytes(c.mem_read(SP-512,14))==raw
        assert [c.reg_read(r) for r in REG[4:12]]==SEED[4:12] and c.reg_read(arm.UC_ARM_REG_SP)==SP
        hist['direct_copy_returns']+=1
        for mode,presence,request,gate in product((0,1,255),range(4),(0,129),(0,255)):
            selected=2 if mode else 0
            slot=CONTEXT+0x75c+20*selected
            present=bool(presence&(2 if selected else 1))
            active=bool(request and gate and present)
            for ix in (0,2):
                q=CONTEXT+0x75c+20*ix
                putword(q+4,RECORD if presence&(2 if ix else 1) else 0)
                putword(q+12,0)
                putword(q+16,0)
            c.mem_write(CONTEXT+0x7c8,bytes([mode]))
            c.mem_write(ROOT+0x41a4,bytes([request]))
            c.mem_write(SETTINGS+0x10,bytes([gate]))
            c.mem_write(SETTINGS+0xbe,raw)
            c.mem_write(dst_page,b'\xa5'*4096)
            c.mem_write(STACK,b'\xa5'*4096)
            stores.clear()
            supplied.clear()
            visited.clear()
            coeff_reads.clear()
            seed(ROOT)
            until(WRAPPER,0x63becef8 if active else 0x63dc6e88)
            assert [v[1:] for v in visited if v[0]==OWNER]==[(CONTEXT,ROOT+0x1284,ROOT+0x41a0,ROOT+0x41a8)]
            assert [v[2] for v in visited if v[0]==SLOT]==[selected]*(2 if request and gate else 1)
            assert [v[1:3] for v in visited if v[0]==TOGGLE]==([(slot,0)] if present else [])
            assert coeff_reads==(list(range(0xbe,0xcc,2)) if request and gate else [])
            expected=bytearray(b'\xa5'*4096)
            if active:
                assert supplied==[raw] and stores==list(zip(OFFSETS,values,strict=True))
                for off,v in stores:
                    expected[(RECORD+off)-dst_page:(RECORD+off)-dst_page+4]=pack('<I',v)
                assert bytes(c.mem_read(FRAME+8,14))==raw
                assert c.reg_read(arm.UC_ARM_REG_SP)==FRAME
                frame_text(0,values)
                # Start a distinct original second-report window using only the
                # already captured seven halfwords and its original frame layout.
                c.reg_write(arm.UC_ARM_REG_SP,FRAME)
                assert bytes(c.mem_read(FRAME+8,14))==raw
                frame_text(1,values)
                assert bytes(c.mem_read(FRAME+8,14))==raw
                hist['first_reports']+=1
                hist['separate_second_reports']+=1
            else:
                assert not stores and not supplied
                assert c.reg_read(arm.UC_ARM_REG_SP)==SP
                assert [c.reg_read(r) for r in REG[:3]]==[ROOT,0,0]
                assert [c.reg_read(r) for r in REG[4:12]]==SEED[4:12]
                hist['owner_returns_to_wrapper_tail']+=1
            assert c.mem_read(dst_page,4096)==expected
    return {'stock_sha256':SHA,'counts':dict(hist),'report_text_sha256':digest.hexdigest()}


if __name__=='__main__':
    print(json.dumps(replay(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the two tagged RdcWB formats and the four indexed local entries."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, WRAPPER, OWNER, COPY, SLOT, MODE, TOGGLE, PTR, LOGGER, SETTINGS, PIC, WB, CLIP, TEXT, stock


def check(file,index,refs):
    image=stock(file)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def operand(pc):
        i,=md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    def word(a):
        return unpack_from('<I',image,a-BASE)[0]
    for load,lit,add,target in ((0x63becef0,0x63becf24,0x63becef6,WB),(0x63becefc,0x63becf28,0x63becf02,CLIP)):
        assert operand(load)==('ldr',f'r0, [pc, #{lit-((load+4)&~3):#x}]')
        assert operand(add)==('add','r0, pc') and (add+4+word(lit))&0xffffffff==target
    assert 0x63bece5a+word(0x63becf1c)+word(0x63becf20)==PIC and word(PIC)==SETTINGS
    calls={0x63dc6e7a:OWNER,0x63bece50:MODE,0x63bece64:SLOT,0x63bece6c:TOGGLE,
           0x63becec4:MODE,0x63beced4:SLOT,0x63becede:COPY,0x63becef8:LOGGER,0x63becf0c:LOGGER,
           0x63becf14:TOGGLE,0x63d4189a:PTR}
    for pc,target in calls.items():
        assert operand(pc)==('bl',f'#{target:#x}')
    assert operand(0x63ccde0c)==('b.w','#0x63ccdd64')
    assert operand(0x63dc6e88)==('b.w','#0x63dc6b9a')
    assert operand(0x63cbe090)==('ldr','r0, [r0, #4]')
    sizes={OWNER:228,WRAPPER:42,SLOT:30,COPY:92}
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals['functions'])==58144 and signals['meta']['image_sha256']==SHA
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,n in sizes.items():
            assert domains.get(va,'9R')=='9R'
            assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(n,'code','prologue')]
        for caller,callee,expected in ((WRAPPER,OWNER,[0x63dc6e7a]),(OWNER,COPY,[0x63becede]),
                                      (OWNER,SLOT,[0x63bece64,0x63beced4]),(SLOT,PTR,[0x63d4189a])):
            assert db.execute("select site_va from call_edge where caller_va=? and callee_va=? and kind='bl' order by site_va",(caller,callee)).fetchall()==[(v,) for v in expected]
        assert db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',(WRAPPER,)).fetchall()==[
            (0x63d323aa,0x63d323e0),(0x63d36e48,0x63d36ea8)]
        assert db.execute('select s.va,s.text from string_tag t join string s on s.va=t.string_va where t.tag=? order by s.va',('CC',)).fetchall()==[
            (a,t.decode('ascii')) for a,t in zip((WB,CLIP),TEXT,strict=True)]
    for ref in refs:
        for ledger in ('leaf-functions','setting-functions'):
            lines=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/{ledger}.jsonl'],text=True)
            assert not any(int(str(json.loads(line)['va']),0) in sizes for line in lines.splitlines())
        for va in sizes:
            r=subprocess.run(['git','grep','-ilE',f'(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)',ref,'--',
                              'docs/evidence','docs/avcam-map/shards','docs/map/sources'],capture_output=True)
            assert r.returncode==1 and not r.stdout and not r.stderr
    print('Four S9R entries, seven-field transfer and both original CC report calls authenticated.')


if __name__=='__main__':
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ['ed4af0c6','c3649228'])
```
