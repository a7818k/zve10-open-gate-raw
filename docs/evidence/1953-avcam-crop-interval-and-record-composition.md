# E1953 — Q14 crop intervals and paired record composition

The packaged ILCE-6400 v2.00 ORIL has 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. All three exact Thumb entries belong to S9R in the corrected 58,144-function index.

| Entry | Indexed span | Original call provenance | Complete cases |
| --- | ---: | --- | ---: |
| `0x63cd0970` | 88 bytes | BL at `0x63761d92`, `0x63761eba` and `0x63cd075e` | 704 |
| `0x63cba604` | 142 bytes | BL at `0x63cbe684` and tail branch at `0x63cbe6a4` | 48 |
| `0x63cbe65e` | 74 bytes | BL at `0x63758202` | 48 |

## Crop interval

The original leaf takes offset A, width W, additive bias B and per-step increment M in r0–r3. Three separate aligned u32 output pointers follow on the caller's stack in the order pixel, phase and count. The tested contract admits nonnegative A, positive W and M, a signed B, and products and sums representable in signed 32-bit arithmetic. Let Q=16,384, S=A×M+B and T=S+(W−1)×M.

- If S is positive, pixel is floor(S/Q) and phase is S mod Q.
- If S is zero or negative, pixel is zero and phase is S+Q×ceil(S/Q), stored in its low 32 bits.
- The count is 1−pixel plus floor(T/Q)+1 when T is positive, or 1−pixel when T is zero or negative.

The original stores phase first, then pixel, then count, and returns one. The 704 fixtures cover positive and negative exact grid points, their neighbors, and zero start or end. They require native epilogue return and compare the three output words and their canaries. The count formula is the observed local value. It carries no further interpretation about active image boundaries.

## Crop-record composition

The original `0x63cba604` composes two aligned input records a and b and a bias word D into ten 32-bit destination words. In the table, indices count u32 words. Additions and subtractions are modulo 2³².

| Output indices | Values in index order |
| --- | --- |
| 0–3 | b[0]−b[2]+D+a[2], b[1], a[2], a[3] |
| 4–7 | b[4]+D, b[5], a[6], a[7] |
| 8–9 | a[2]−a[6]+b[8]+b[6]−b[2]+D, b[9] |

The original store order is 2, 0, 1, 3, 4, 5, 6, 8, 9, 7. It returns with the destination pointer in r0. Its decoded body returns at `0x63cba648`. The index size includes bytes beyond that return.

The wrapper `0x63cbe65e` takes two source object pointers and an aligned destination with room for two contiguous 40-byte output records and one trailing u32. It writes the first bias at destination+0x50 before composition. The first call uses the two source +0x20 records with the first bias in r3. The second uses the two source +0x48 records and the bias at incoming SP. The second composition is a native tail call and the wrapper returns with r0 pointing to the second output record. The verifier checks both original call operand sets, all 21 destination stores and unchanged neighboring bytes.

The direct composition and wrapper fixtures distinguish copied, added and subtracted fields, including zero and two's-complement offsets. All runs use disjoint source, destination and aligned private stack memory and require restored SP and r4–r11. The local contracts support SPEC_READY for these three exact entries. Related crop producers and the optical meaning of the individual record fields stay outside the claim.

On main `d556df25`, the prior cross-build ledger cites `0x63cba604` as a translated address. That reference supplies provenance without separate maturity credit for this exact entry. No duplicate function grade appears in #389's 200-row proposal, #390–#392, or earlier checked photographic proposal rows.

Use Python with Unicorn 2.1.4. Membership also needs Capstone 5.0.7 and the corrected image SQLite index with xrefs. Set `PACKET` to this directory. Extra JSONL ledger paths can be appended to the membership command.

Save the Python blocks below as `verify.py` and `membership.py` in `PACKET`. To build the stock index locally, run `python -m tools.research.avcam_indexer build "$ORIL_IMAGE" --out artifacts/analysis/round23-index` and set `AVCAM_INDEX` to the resulting `avcam_map.sqlite`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONDONTWRITEBYTECODE=1 PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

The twin 800-case receipts have SHA-256 `3be1268a0466c0e6c8facd385f047dc633acce5560d6ee0d4026a3f9ce8d922c`.

### verify.py

```python
"""Replay one original Q14 crop interval and two crop-record composition entries."""
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None,stack_pointer=SP,fence=None,stack_delta=0,trace_memory=True,read_trace=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,stack_pointer)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_READ:
            if read_trace is not None:
                read_trace.append((vm.reg_read(arm.UC_ARM_REG_PC),addr,n))
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    if trace_memory:
        vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        if fence is not None:
            vm.emu_start(entry|1,fence,count=limit)
            assert vm.reg_read(arm.UC_ARM_REG_PC)==fence
        vm.emu_start((fence or entry)|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop], (hex(entry),regs,hex(vm.reg_read(arm.UC_ARM_REG_PC)),len(pcs),[hex(i) for i in pcs[-10:]])
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==stack_pointer+stack_delta
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


Q14,MIX,PAIR=0x63cd0970,0x63cba604,0x63cbe65e
MOD=2**32
STORE_ORDER=(2,0,1,3,4,5,6,8,9,7)
SAVED={i:0x3800a070+i for i in range(4,12)}

def crop_interval():
    cases=[]
    sp=SP-0x80
    for offset in (0,1,7,16):
        for width in (1,2,9,31):
            for step in (1,8191,16384,23811):
                for start in (-32769,-32768,-16385,-16384,-16383,-1,0,1,16383,16384,16385):
                    bias=start-offset*step
                    last=start+(width-1)*step
                    pixel=max(0,start//16384)
                    if start<=0:
                        phase=start+16384*(-((-start)//16384))
                    else:
                        phase=start%16384
                    count=1-pixel+(last//16384+1 if last>0 else 0)
                    fixture=bytearray(b'\xa5'*20)
                    target=(A+4,A+8,A+12)
                    got,writes,_,pcs,out,regs=replay(Q14,{0:offset,1:width,2:bias,3:step,**SAVED},
                        ((Q14,0x63cd09c4),),readonly=((sp,sp+12),),scratch=((A,A+20),(sp-16,sp)),
                        staged=((A,fixture),(sp,pack('<3I',*target))),stop=RET,
                        stack_pointer=sp,stack_bytes=0,limit=64)
                    assert got==1 and pcs[-1]==0x63cd09c2
                    assert all(regs[i]==v for i,v in SAVED.items())
                    assert [w for w in writes if A<=w[0]<A+20]==[
                        (target[1],4,phase%MOD),(target[0],4,pixel),(target[2],4,count)]
                    assert out[0]==b'\xa5'*4+pack('<3I',pixel,phase%MOD,count)+b'\xa5'*4
                    cases.append(dict(offset=offset,width=width,step=step,start=start,
                                      pixel=pixel,phase=phase,count=count))
    return cases

def mix(left,right,bias):
    a,b=left,right
    return tuple(x%MOD for x in (
        b[0]-b[2]+bias+a[2],b[1],a[2],a[3],b[4]+bias,b[5],a[6],a[7],
        a[2]-a[6]+b[8]+b[6]-b[2]+bias,b[9]))

def records():
    cases=[]
    sp=SP-0x80
    for seed in range(48):
        fields=[]
        for stream in range(4):
            base=seed*(stream+2)+stream*97
            values=[(base+(i+1)*(97-11*stream)) for i in range(10)]
            if seed%3==0:
                values[(seed+stream)%10]=0
            if seed%5==0:
                # Offsets retain their two's-complement bit pattern.
                values[(seed+stream+4)%10]=(MOD-values[(seed+stream+4)%10])%MOD
            fields.append(values)
        biases=(17*seed,(-13*seed)%MOD)
        for entry in (MIX,PAIR):
            dest=A+4
            stage=[(A,b'\xa5'*92),(B+0x20,pack('<20I',*fields[0],*fields[2])),
                   (DEST+0x20,pack('<20I',*fields[1],*fields[3]))]
            permitted=((B+0x20,B+0x70),(DEST+0x20,DEST+0x70))
            code=((MIX,0x63cba64a),)
            args={0:dest,1:B+0x20,2:DEST+0x20,3:biases[0],**SAVED}
            bands=(mix(fields[0],fields[1],biases[0]),)
            if entry==PAIR:
                permitted+=((sp,sp+4),)
                stage.append((sp,pack('<I',biases[1])))
                code+=((PAIR,0x63cbe6a8),(0x63cbb672,0x63cbb676),(0x63cbe4c6,0x63cbe4ca))
                args.update({1:B,2:DEST})
                bands+= (mix(fields[2],fields[3],biases[1]),)
            got,writes,obs,pcs,out,reg=replay(entry,args,code,readonly=permitted,
                scratch=((A,A+92),(sp-64,sp)),staged=stage,stop=RET,
                stack_pointer=sp,stack_bytes=0,limit=170,calls=(MIX,))
            expected=[(dest+0x50,4,biases[0])] if entry==PAIR else []
            for band,values in enumerate(bands):
                expected.extend((dest+40*band+4*i,4,values[i]) for i in STORE_ORDER)
            payload=b''.join(pack('<10I',*band) for band in bands)
            if entry==PAIR:
                payload+=pack('<I',biases[0])
                assert [args for _,args in obs]==[
                    (dest,B+0x20,DEST+0x20,biases[0]),(dest+40,B+0x48,DEST+0x48,biases[1])]
            assert got==dest+(40 if entry==PAIR else 0) and pcs[-1]==0x63cba648
            assert all(reg[i]==v for i,v in SAVED.items())
            assert [w for w in writes if A<=w[0]<A+92]==expected
            assert out[0]==b'\xa5'*4+payload+b'\xa5'*(88-len(payload))
            cases.append(dict(seed=seed,entry=hex(entry),bands=bands,biases=biases))
    return cases

if __name__=='__main__':
    print(json.dumps(dict(image_sha256=SHA,interval=crop_interval(),records=records()),indent=2))
```

### membership.py

```python
"""Verify exact original crop owners, canonical index rows and direct callers."""
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import orig,SHA,Q14,MIX,PAIR

db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
signals=avcam_shards._signals(db)
assert signals['meta']['image_sha256']==SHA and len(signals['functions'])==58144
owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
sizes={Q14:88,MIX:142,PAIR:74}
for entry,size in sizes.items():
    assert owners.get(entry,'9R')=='9R'
    assert db.execute('select size,region,origins from function where va=?',(entry,)).fetchall()==[(size,'code','prologue')]
edges={Q14:(0x63761d92,0x63761eba,0x63cd075e),
       MIX:(0x63cbe684,),PAIR:(0x63758202,)}
decoder=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
for entry,sites in edges.items():
    for site in sites:
        op,=decoder.disasm(orig(site,4),site)
        assert (op.mnemonic,op.op_str)==('bl',f'#{entry:#x}')
        assert db.execute('select callee_va from call_edge where site_va=?',(site,)).fetchall()==[(entry,)]
op,=decoder.disasm(orig(0x63cbe6a4,4),0x63cbe6a4)
assert (op.mnemonic,op.op_str)==('b.w',f'#{MIX:#x}')
for name in sys.argv[3:]:
    seen=set()
    for line in Path(name).read_text().splitlines():
        try:
            row=json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(row,dict) and 'va' in row:
            seen.add(int(row['va'],16))
    assert not seen.intersection(sizes),name
print(json.dumps(dict(shard='9R',size={hex(k):v for k,v in sizes.items()},
                      direct={hex(k):[hex(s) for s in v] for k,v in edges.items()},
                      original_tail='0x63cbe6a4',ledgers=len(sys.argv)-3),indent=2))
```
