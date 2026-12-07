# E2230 — Selection of the calibration records used by the field transfers

E2227 showed how three original calls consume calibration records already present in the caller's registers. This replay starts at the original caller entry `0x63dc5a88`. It follows the real slot selectors and the subsequent field writes on one continuous path, ending at `0x63dc5b4c` before the optional virtual calls. A BL at `0x63beadd0` independently identifies the caller entry.

| Exact S9R entry | Bytes | Grade | Verified scope |
| --- | ---: | --- | --- |
| `0x63dc5a88` | 280 | LOCATED | The original mode dispatch selects seven local records and then performs the three gated field transfers. Further callbacks and the outer tail remain open. |
| `0x63d417ca` | 24 | SPEC_READY | Checks the selected slot at context +12×index and returns its address when its pointer at +4 is present, otherwise zero. |
| `0x63d417e2` | 26 | SPEC_READY | Applies the same presence test to the slot at context +0x6c +12×index. |
| `0x63d417fc` | 44 | SPEC_READY | Tests the slot at context +0xb4 +12×index first and falls back to context +0xd8 +12×index if needed. Returns zero when both are absent. |

The input context and source are private records. With mode byte zero, the parent selects bank index 0. For either nonzero mode byte tested it selects bank index 2. The first two selector results in the table above feed the second and third transfers verified by E2227. The fallback selector supplies the later optional operation whose record is live in r7 at the stop. The first of E2227's three transfers obtains its destination from the distinct E2224 selector and requires request byte +0x4e to equal 1. The second and third require their own selected records to be present.

The 36 complete direct selector calls cover indices 0, 1 and 2 with both presence states and all four primary/fallback combinations. The checker compares the order of original pointer reads, the actual returned slot addresses, callee-saved registers, and stack restoration. It checks that a successful primary read suppresses the fallback read.

Per extraction, 2,304 runs start at the owner's original entry. The fixtures cross three mode bytes (0, 1, 255), 256 presence patterns and three request bytes (0, 1, 255). They make 2,688 original field calls. In 576 runs the selected fallback record is the second one. The independently computed read sequence covers the mode byte, the selected slot pointers, the source gate, destination pointer reloads and each source halfword or word. An independent byte-level reference checks the complete writable destination pages and the exact order of field writes. The full set of selected records at the output boundary remains in the measured registers with the original stack frame still active.

The three transfer children keep their E2227 grades. The slot selectors operate on initialized, word-aligned contexts with valid slot indices and disjoint destination records. These results describe the local data structure and do not establish where a physical camera backs the records.

## Reproduction

Both independent ILCE-6400 v2.00 stock extractions have length 16,674,456, base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Use Unicorn 2.1.4, Capstone 5.0.9 (module 5.0.7), and the corrected SQLite index with 58,144 candidate entries. Save the two scripts together and run from the repository root.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" add90a8b 93cafe37
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" add90a8b 93cafe37
```

Both receipts have SHA-256 `b61e90ce4a23da44dafeeb0b67abea5f7d5563b58b923743e83e0889d1956625`.

### verify.py

```python
"""Replay the original calibration slot selectors into the three field transfers."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER,STOP,FIELD_START=0x63dc5a88,0x63dc5b4c,0x63dc5b14
PTR,MODE=0x63cbe090,0x63d40fb4
METHODS=(0x63d4188a,0x63d417ca,0x63d417e2,0x63d417fc,0x63d41828,0x63d41858,0x63d418a8)
TRANSFER=(0x63ccdd70,0x63cc43bc,0x63cc452e)
GROUPS=((0x75c,),(0,),(0x6c,),(0xb4,0xd8),(0x1ec,0x210),(0x6cc,0x6f0),(0x7bc,))
STRIDES=(20,12,12,12,12,12,0)
FIELDS=((0x10a28,0x10a2c,0x10a30,0x10a34,0x10a48),tuple(range(0x1118c,0x111ac,4)),(0x880,))
CTX,SRC,DST,STACK,END=0x20000000,0x21000000,0x22000000,0x23000000,0x24000000
SP=STACK+0x800
REG=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
SEEDS=[0xa9e70000+i for i in range(13)]
CODE=((OWNER,STOP),(MODE,MODE+6),(PTR,PTR+4),(0x63d417ca,0x63d418c0),
      (0x63ccdce0,0x63ccdd10),(0x63ccdd40,0x63ccdd4c),(0x63ccdd70,0x63ccddb4),
      (0x63cc435c,0x63cc4424),(0x63cc4528,0x63cc4540))


def stock(file):
    if not __debug__:
        raise RuntimeError("Use an interpreter with assertions enabled")
    image=Path(file).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    return image


def replay(image):
    c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for page in sorted({a&~4095 for a,_ in CODE}):
        c.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        c.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (CTX,SRC):
        c.mem_map(page,4096,u.UC_PROT_READ)
    outpages=sorted({(DST+off)&~4095 for row in FIELDS for off in row})
    for page in (STACK,*outpages):
        c.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    reads,stores,entries,fields=[],[],[],[]
    seen_at_fields=[]
    def ins(vm,pc,n,_):
        assert any(lo<=pc<pc+n<=hi for lo,hi in CODE),hex(pc)
        if pc in METHODS:
            entries.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        if pc==FIELD_START:
            seen_at_fields[:]=[vm.reg_read(REG[i]) for i in (11,8,10,7,9,6,0)]
        if pc in TRANSFER:
            fields.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
    def access(vm,kind,a,n,v,_):
        if SP-128<=a<a+n<=SP:
            return
        if kind==u.UC_MEM_WRITE:
            assert n==4 and a&~4095 in outpages,hex(a)
            stores.append((a-DST,v&0xffffffff))
        else:
            assert CTX<=a<a+n<=CTX+4096 or SRC<=a<a+n<=SRC+80,hex(a)
            reads.append((a,n))
    c.hook_add(u.UC_HOOK_CODE,ins)
    c.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    def run(entry,end,args):
        reads.clear()
        stores.clear()
        entries.clear()
        fields.clear()
        seen_at_fields.clear()
        for r,v in zip(REG,SEEDS,strict=True):
            c.reg_write(r,v)
        for r,v in zip(REG,args):
            c.reg_write(r,v)
        c.reg_write(arm.UC_ARM_REG_SP,SP)
        c.reg_write(arm.UC_ARM_REG_LR,END|1)
        c.emu_start(entry|1,end,count=1500)
        assert c.reg_read(arm.UC_ARM_REG_PC)==end
    def offsets(which,idx):
        return [base+STRIDES[which]*idx for base in GROUPS[which]]
    def expect(row,raw):
        available=[bool(int.from_bytes(raw[off+4:off+8],'little')) for off in row]
        winner=next((j for j,v in enumerate(available) if v),None)
        return (CTX+row[winner] if winner is not None else 0,
                [(CTX+o+4,4) for o in (row if winner is None else row[:winner+1])])
    counts=Counter()
    digest=sha256()
    for which,idx,mask in product((1,2,3),range(3),range(4)):
        row=offsets(which,idx)
        raw=bytearray(4096)
        for j,off in enumerate(row):
            pack_into('<I',raw,off+4,(DST+4*j) if mask&(1<<j) else 0)
        c.mem_write(CTX,bytes(raw))
        want,accesses=expect(row,raw)
        run(METHODS[which],END,(CTX,idx))
        assert c.reg_read(REG[0])==want and reads==accesses and not stores
        assert c.reg_read(arm.UC_ARM_REG_SP)==SP and [c.reg_read(r) for r in REG[4:12]]==SEEDS[4:12]
        counts['direct_selector_returns']+=1
    for mode,mask,request in product((0,1,255),range(256),(0,1,255)):
        idx=2 if mode else 0
        raw=bytearray(4096)
        raw[0x7c8]=mode
        # Distinct non-selected bank contents detect accidental bank substitution.
        for g in range(6):
            for off in offsets(g,2-idx):
                pack_into('<I',raw,off+4,0x1a1a00)
        rows=[offsets(g,idx) for g in range(7)]
        for g,row in enumerate(rows):
            for j,off in enumerate(row):
                bit=(g if j==0 else (g+4)%8)
                pack_into('<I',raw,off+4,DST if mask&(1<<bit) else 0)
        c.mem_write(CTX,bytes(raw))
        src=bytearray(80)
        src[0x4e]=request
        values=((mask,31,0x8100+mask,0xffff,0xa43b),
                tuple((0xff000080+i*0x11113+mask) for i in range(8)),(0x7000+mask,))
        for o,fmt,vv in zip((0,12,44),('<5H','<8I','<H'),values,strict=True):
            pack_into(fmt,src,o,*vv)
        c.mem_write(SRC,bytes(src))
        blanks={p:bytearray(b'\xa5'*4096) for p in outpages}
        for p,page in blanks.items():
            c.mem_write(p,bytes(page))
        run(OWNER,STOP,(SRC,CTX))
        selections=[expect(row,raw) for row in rows]
        target=[sel for sel,_ in selections]
        assert seen_at_fields==target
        assert [c.reg_read(REG[i]) for i in (11,8,10,7,9,6,4)]==target
        assert entries[:6]==[(m,CTX,idx) for m in METHODS[:6]]
        assert len(entries)==7 and entries[-1][:2]==(METHODS[-1],CTX)
        expected_reads=[(CTX+0x7c8,1),*[r for _,rs in selections for r in rs],(SRC+0x4e,1)]
        expected_stores=[]
        expected_calls=[]
        for i,(off,width,places,vals) in enumerate(zip((0,12,44),(2,4,2),FIELDS,values,strict=True)):
            if target[i] and (i>0 or request==1):
                expected_calls.append((TRANSFER[i],target[i],SRC+off))
                for k,(dst,val) in enumerate(zip(places,vals,strict=True)):
                    expected_reads.extend([(target[i]+4,4),(SRC+off+k*width,width)])
                    expected_stores.append((dst,val))
                    a=DST+dst
                    pack_into('<I',blanks[a&~4095],a%4096,val)
        assert reads==expected_reads and fields==expected_calls
        assert stores==expected_stores
        assert c.reg_read(arm.UC_ARM_REG_SP)==SP-40
        assert all(c.mem_read(p,4096)==b for p,b in blanks.items())
        counts['owner_windows']+=1
        counts['original_field_calls']+=len(fields)
        counts['fallback_selected']+=target[3]==CTX+rows[3][1]
        digest.update(pack('<7I',*target))
    return {'stock_sha256':SHA,'cases':dict(counts),'selection_sha256':digest.hexdigest()}


if __name__=='__main__':
    print(json.dumps(replay(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Authenticate the original calibration caller, selectors and bounded field calls."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, SHA, OWNER, PTR, MODE, METHODS, TRANSFER, stock


def check(file,index,refs):
    image=stock(file)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(pc):
        i,=md.disasm(image[pc-BASE:pc-BASE+4],pc,count=1)
        return i.mnemonic,i.op_str
    groups=((0x63dc5a9e,0x63dc5ad6),(0x63dc5aa8,0x63dc5ae0),(0x63dc5ab2,0x63dc5aea),
            (0x63dc5abc,0x63dc5af4),(0x63dc5ac6,0x63dc5afe),(0x63dc5b08,),(0x63dc5b10,))
    all_calls=[(pc,dst) for sites,dst in zip(groups,METHODS,strict=True) for pc in sites]
    all_calls.extend(zip((0x63dc5b28,0x63dc5b38,0x63dc5b48),TRANSFER,strict=True))
    assert op(0x63dc5a92)==('bl',f'#{MODE:#x}') and op(0x63beadd0)==('bl',f'#{OWNER:#x}')
    assert all(op(pc)==('bl',f'#{dst:#x}') for pc,dst in all_calls)
    assert all(op(pc)==('bl',f'#{PTR:#x}') for pc in (0x63d417d4,0x63d417ee,0x63d4180a,0x63d4181a))
    sizes={OWNER:280,METHODS[1]:24,METHODS[2]:26,METHODS[3]:44}
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro&immutable=1',uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals['functions'])==58144 and signals['meta']['image_sha256']==SHA
        domains=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,n in sizes.items():
            assert domains.get(va,'9R')=='9R'
            assert db.execute('select size,region,origins from function where va=?',(va,)).fetchall()==[(n,'code','prologue')]
        assert db.execute('select caller_va,site_va,kind from call_edge where callee_va=?',(OWNER,)).fetchall()==[(0x63bead58,0x63beadd0,'bl')]
        for pc,dst in all_calls:
            assert db.execute('select callee_va,kind from call_edge where site_va=? and caller_va=?',(pc,OWNER)).fetchall()==[(dst,'bl')]
    for ref in refs:
        for ledger in ('leaf-functions','setting-functions'):
            data=subprocess.check_output(['git','show',f'{ref}:docs/avcam-map/{ledger}.jsonl'],text=True)
            assert not any(int(str(json.loads(line)['va']),0) in sizes for line in data.splitlines())
        for va in sizes:
            r=subprocess.run(['git','grep','-ilE',f'(^|[^0-9a-f])(0x)?{va:x}([^0-9a-f]|$)',ref,'--',
                              'docs/evidence','docs/avcam-map/shards','docs/map/sources'],capture_output=True)
            assert r.returncode==1 and not r.stdout and not r.stderr
    print('Exact entries, paired mode branches and three field transfers authenticated.')


if __name__=='__main__':
    check(sys.argv[1],sys.argv[2],sys.argv[3:] or ['add90a8b','93cafe37'])
```
