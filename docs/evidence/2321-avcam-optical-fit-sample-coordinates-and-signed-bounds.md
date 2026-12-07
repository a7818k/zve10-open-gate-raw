# E2321 — Optical fit sample coordinates and signed bounds

The local sample loop in the E2239 lens curve fit calls `0x63cecc6e` at `0x637e0ae0`. This function reads two histories using the same sample ordinal. One supplies a base coordinate, and the other supplies a signed correction. The returned word goes directly to two signed comparisons before a sample can reach the append stage studied in E2276.

| Original entry | Indexed bytes | Result on the admitted records |
| --- | ---: | --- |
| `0x63cecc6e` | 54 | Base coordinate plus a signed 16-bit correction, modulo 2³² |
| `0x63ce0724` | 30 | Address of the selected four-byte sample |
| `0x63ce0756` | 20 | Address of the selected 52-byte row |
| `0x63ce0710` | 20 | Intermediate index for the word history |
| `0x63ce0742` | 20 | Intermediate index for the row history |
| `0x63ce06ee` | 34 | Inner 52-byte-row lookup using the original selector-zero accessor |

The two independent outer history headers are at context +0x754 for words and +0x72c for rows. For either history, let `n` be the input ordinal. The intermediate index is `n + outer[0xc] + outer[0x24] − inner[0xc]`, with word arithmetic. The inner lookup adds back its own +0xc. The original packaged selector-zero accessor then reduces the word modulo the positive capacity from inner +4. The result selects an element from the backing array at inner +0x20. The stride is four bytes for a base word and 52 bytes for a correction row. The two histories can select different element numbers. E2279 established the four-byte inner lookup and the selector identity in related optical buffers.

The numerical caller passes a lane by reference. A zero bank argument selects the nine halfwords beginning at row +18. A nonzero bank selects the halfwords at row +0. The original adds the signed halfword to the full base word. In a separate run starting at the original fit loop, the two signed comparisons admit the result only when `lower < coordinate < upper`. Either equality rejects it. The loop observations end at those original branch destinations, before the sample append.

All six entries ran from their exact starts to native return. Their ordered private reads, mathematical results, original selector operands, restored stack pointer and callee-saved registers were checked. No entry writes to the sample records. The verifier observes data accesses and restricts execution to the admitted original numerical code. The independent oracle derives the final selected element after cancelling the intermediate offset, while direct calls check the intermediate word itself. The 30- and 34-byte indexed spans include instructions for adjacent entries after the native tail branch or return. Those instructions receive no credit.

Private input fixtures include both layouts, all lanes 0–8, zero and two nonzero bank values, capacities from 1 through 60 at selected values, unsigned index wrap, and signed halfword extrema. Both bounded indices and reductions with nonzero remainder occur. The fit loop establishes the operand roles. Binding the input histories used here to the packaged selector-zero callback is a fixture assumption. The acquisition of the histories on the camera and behavior under other callbacks remain open.

Each stock extraction reproduced 9,728 complete native calls, including 8,208 calls to the coordinate calculation and 304 direct calls to each of the other five entries. Separately, 44,725 caller windows reached the original admission branches. Of those, 14,408 admitted a coordinate, 15,412 rejected an exact bound and 14,905 rejected a coordinate strictly outside the interval. The coordinate corpus included 1,906 wrapped signed additions. The six exact S9R rows advance from UNMAPPED to SPEC_READY for these numerical contracts. E2277 and E2279 used the 52-byte-row resolver's address as an exclusive code boundary. An existing shard note mentions a different caller of the word resolver while identifying a disassembly artifact. Neither observation assigned a function grade.

## Reproduction

Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-entry index. Save the two Python fences under `PACKET`. Both independent ILCE-6400 v2.00 stock extractions have 16,674,456 bytes at base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" edd7be1f 965247b3
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" edd7be1f 965247b3
```

Both receipts have SHA-256 `90600446c4d32508f24b14a74b255686ae771f5cd37601a13b0e4a55ebf1bf2b`.

### verify.py

```python
"""Replay optical-fit sample lookup and its strict signed-coordinate admission."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, pack_into, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PARENT, WORD, ROW = 0x63cecc6e, 0x63ce0724, 0x63ce0756
WORD_INDEX, ROW_INDEX, ROW_AT = 0x63ce0710, 0x63ce0742, 0x63ce06ee
WORD_AT, SELECTOR, SLOT = 0x63ce06d8, 0x63ce3c28, 0x645a7868
WINDOW, ACCEPT, REJECT = 0x637e0ad8, 0x637e0af2, 0x637e0b30
CODE = ((PARENT,0x63cecca4), (0x63ce05c4,0x63ce05ca), (WORD_AT,0x63ce076a),
        (0x63cec9ea,0x63cec9f0), (SELECTOR,0x63ce3c3a),
        (0x635d9b28,0x635d9d7a), (0x635d9d84,0x635d9d9e), (WINDOW,ACCEPT))
MASK = (1 << 32) - 1
CTX, HEAD, DATA, STACK = (0x26910000+i*4096 for i in range(4))
SP, RET, LANE = STACK+0x800, STACK+0x2000, CTX+0x400
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CAPS = ((1,2),(3,5),(7,4),(13,9),(60,60))
PROFILES = ((0,0,0,0,0,0), (2,5,1,6,3,8), (0,0,11,0,1,8),
            (MASK,2,11,3,MASK-1,15))
ENTRIES = (PARENT,WORD,ROW,WORD_INDEX,ROW_INDEX,ROW_AT)

def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    assert unpack_from("<I",image,SLOT-BASE)==(SELECTOR|1,)
    return image

def signed(word):
    return (word & 0x7fffffff) - (word & 0x80000000)

def verify(image):
    cpu = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages = {p for lo,hi in CODE for p in range(lo&~4095,((hi-1)&~4095)+1,4096)}
    for p in code_pages:
        cpu.mem_map(p,4096,5)
        cpu.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (CTX,HEAD,DATA,STACK):
        cpu.mem_map(p,4096,3)
    observed, callbacks = [], []
    counts = Counter()
    traces = sha256()

    def block(vm,pc,size,_):
        assert any(lo<=pc<pc+size<=hi for lo,hi in CODE),(hex(pc),size)
        if pc==SELECTOR:
            callbacks.append((vm.reg_read(R[0]),vm.reg_read(R[1])))

    def read(vm,kind,at,size,value,_):
        if CTX<=at<STACK:
            observed.append((at,size))
        else:
            assert SP-160<=at<at+size<=SP+0x60,(hex(at),size)

    def write(vm,kind,at,size,value,_):
        assert SP-160<=at<at+size<=SP,(hex(at),size)

    cpu.hook_add(u.UC_HOOK_BLOCK,block)
    cpu.hook_add(u.UC_HOOK_MEM_READ,read)
    cpu.hook_add(u.UC_HOOK_MEM_WRITE,write)
    untouched = bytes([0xba])*4096
    def run(entry,args,result,reads,selectors,bounds=None):
        observed.clear()
        callbacks.clear()
        saved = [0x54763000+n for n in range(8)]
        for reg,value in zip(R[4:12],saved):
            cpu.reg_write(reg,value)
        for reg,value in zip(R,args):
            cpu.reg_write(reg,value)
        cpu.mem_write(STACK,untouched)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        stop=RET
        if bounds:
            lo,hi=bounds
            for offset,val in ((0x24,CTX),(0x28,args[3]),(0x2c,hi),(0x30,lo),(0x3c,lane)):
                cpu.mem_write(SP+offset,pack("<I",val&MASK))
            cpu.reg_write(R[6],sample)
            stop=ACCEPT if lo<signed(result)<hi else REJECT
        cpu.emu_start(entry|1,stop,count=600)
        assert cpu.reg_read(arm.UC_ARM_REG_PC)==stop and cpu.reg_read(arm.UC_ARM_REG_SP)==SP
        assert cpu.reg_read(R[0])==(result&MASK)
        if bounds:
            assert cpu.reg_read(R[4])==(result&MASK)
        else:
            assert [cpu.reg_read(reg) for reg in R[4:12]]==saved
        assert observed==reads and callbacks==selectors,(hex(entry),observed,reads,callbacks,selectors)
        counts[hex(entry)]+=1
        if bounds:
            counts["accepted" if stop==ACCEPT else "rejected"]+=1
            counts["equal_lower"]+=int(signed(result)==lo)
            counts["equal_upper"]+=int(signed(result)==hi)
            counts["strictly_outside"]+=int(signed(result)<lo or signed(result)>hi)
        traces.update(pack("<4I",entry,result&MASK,stop,len(selectors)))
        for idx,cap in selectors:
            traces.update(pack("<II",idx,cap))

    # The two header families can have different offsets, capacities and backing strides.
    for layout,(wcap,rcap),settings in product((0,1),CAPS,PROFILES):
        wouter,router=CTX+0x754,CTX+0x72c
        wh,rh=(HEAD+0x40,HEAD+0x140) if not layout else (HEAD+0x340,HEAD+0x200)
        wb,rb=(DATA+0x40,DATA+0x200) if not layout else (DATA+0x100,DATA+0x380)
        assert DATA<=wb<wb+4*wcap<=rb<rb+52*rcap<=DATA+4096
        woff,wend,win,roff,rend,rin=settings
        ctx,header,backing=[bytearray([0xc7])*4096 for _ in range(3)]
        for outer,inner,cap,offset,end,inside,base in ((wouter,wh,wcap,woff,wend,win,wb),
                                                       (router,rh,rcap,roff,rend,rin,rb)):
            for off,val in ((12,offset),(32,inner),(36,end)):
                pack_into("<I",ctx,outer-CTX+off,val)
            for off,val in ((4,cap),(12,inside),(28,SELECTOR|1),(32,base)):
                pack_into("<I",header,inner-HEAD+off,val)
        bases=(0x7fffffff,0x80000000,0,0xffffffff,0x1a6,0xf7970700,0x34567)
        words=[bases[(i+layout)%len(bases)] for i in range(wcap)]
        for i,x in enumerate(words):
            pack_into("<I",backing,wb-DATA+4*i,x)
        extrema=(-32768,32767,-1,0,1,-291,516)
        rows=[]
        for i in range(rcap):
            values=[extrema[(j+3*i+layout)%7] if j%4!=3 else i*101+j*19 for j in range(26)]
            rows.append(values)
            pack_into("<26h",backing,rb-DATA+i*52,*values)
        cpu.mem_write(HEAD,bytes(header))
        cpu.mem_write(DATA,bytes(backing))
        for sample in sorted({0,1,3,rcap-1,rcap,wcap,wcap+1,2*rcap+1,MASK}):
            # The inner offset cancels when the outer resolver passes its adjusted index onward.
            wa=(sample+woff+wend-win)&MASK
            ra=(sample+roff+rend-rin)&MASK
            wx=(sample+woff+wend)&MASK
            rx=(sample+roff+rend)&MASK
            wi,ri=wx%wcap,rx%rcap
            wptr,rptr=wb+4*wi,rb+52*ri
            def index_reads(outer,inner):
                return [(outer+12,4),(outer+32,4),(outer+36,4),(inner+12,4)]
            def direct_reads(inner):
                return [(inner+32,4),(inner+12,4),(inner+28,4),(inner+4,4)]
            wfirst=index_reads(wouter,wh)
            rfirst=index_reads(router,rh)
            wr=wfirst+[(wouter+32,4)]+direct_reads(wh)
            rr=rfirst+[(router+32,4)]+direct_reads(rh)
            cpu.mem_write(CTX,bytes(ctx))
            run(WORD_INDEX,(wouter,sample),wa,wfirst,[])
            run(ROW_INDEX,(router,sample),ra,rfirst,[])
            run(WORD,(wouter,sample),wptr,wr,[(wx,wcap)])
            run(ROW,(router,sample),rptr,rr,[(rx,rcap)])
            run(ROW_AT,(rh,ra),rptr,direct_reads(rh),[(rx,rcap)])
            for lane,bank in product(range(9),(0,1,7)):
                pack_into("<I",ctx,LANE-CTX,lane)
                cpu.mem_write(CTX,bytes(ctx))
                use_lane=lane+(9 if not bank else 0)
                value=(words[wi]+rows[ri][use_lane])&MASK
                full_reads=wr+[(wptr,4)]+rr+[(LANE,4),(rptr+2*use_lane,2)]
                selectors=[(wx,wcap),(rx,rcap)]
                run(PARENT,(CTX,sample,LANE,bank),value,full_reads,selectors)
                v=signed(value)
                counts["wrapped_signed_sum"]+=int(signed(words[wi])+rows[ri][use_lane]!=v)
                bounds=[(-2147483648,2147483647)]
                if -2147483648<v<2147483647:
                    bounds.extend(((v-1,v+1),(v,v+1),(v-1,v)))
                if v>=-2147483646:
                    bounds.append((v-2,v-1))
                if v<=2147483645:
                    bounds.append((v+1,v+2))
                window_reads=[r for r in full_reads if r[0]!=LANE]
                for lo,hi in bounds:
                    run(WINDOW,(CTX,sample,LANE,bank),value,window_reads,selectors,(lo,hi))
        assert bytes(cpu.mem_read(HEAD,4096))==header and bytes(cpu.mem_read(DATA,4096))==backing
        assert bytes(cpu.mem_read(CTX,4096))==ctx
    return {"firmware_sha256":SHA,"unicorn":u.__version__,"counts":dict(sorted(counts.items())),
            "trace_sha256":traces.hexdigest(),"native_returns":sum(counts[hex(e)] for e in ENTRIES),
            "original_caller_windows":counts[hex(WINDOW)]}

if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the exact photographic call edges, six denominator rows and prior grades."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, PARENT, WORD, ROW, WORD_INDEX, ROW_INDEX, ROW_AT, WORD_AT, SHA, stock

BASELINES = ("edd7be1f", "965247b3")
SIZES = {PARENT:54, WORD:30, ROW:20, WORD_INDEX:20, ROW_INDEX:20, ROW_AT:34}
CALLS = ((0x637e0ae0,0x637e0a4c,PARENT),(0x63cecc80,PARENT,WORD),
         (0x63cecc8e,PARENT,ROW),(0x63cecc94,PARENT,0x63cec9ea),
         (0x63ce0728,WORD,WORD_INDEX),(0x63ce075a,ROW,ROW_INDEX),
         (0x63ce06f4,ROW_AT,0x63ce05c4))
SHARD = "docs/avcam-map/shards/S9R_residue.json"
LOOPS = "docs/evidence/2277-avcam-optical-two-pass-quadratic-fit.md"
READERS = "docs/evidence/2279-avcam-optical-fit-indexed-sample-readers.md"

def git(*args):
    return subprocess.check_output(["git",*args],text=True).strip()

def check(image,index,refs):
    dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(site):
        insn,=dis.disasm(image[site-BASE:site-BASE+4],site,1)
        return insn.mnemonic,insn.op_str
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals=avcam_shards._signals(db)
        assert len(signals["functions"])==58144 and signals["meta"]["image_sha256"]==SHA
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for va,size in SIZES.items():
            assert owners.get(va,"9R")=="9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(size,"code","prologue")
        for site,owner,target in CALLS:
            assert op(site)==("bl",f"#{target:#x}")
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchone()==(owner,target,"bl")
        for site,target in ((0x63ce0734,WORD_AT),(0x63ce0766,ROW_AT)):
            assert op(site)==("b.w",f"#{target:#x}")
        assert op(0x63ce06fc)==("blx","r3")
        assert op(0x637e0aea)==("bge","#0x637e0b30") and op(0x637e0af0)==("ble","#0x637e0b30")
    revisions=[]
    for ref in refs:
        rev=git("rev-parse",ref)
        for name in ("leaf-functions","setting-functions"):
            lines=git("show",f"{rev}:docs/avcam-map/{name}.jsonl").splitlines()
            assert all(int(str(json.loads(l)["va"]),0) not in SIZES for l in lines)
        pattern="|".join(f"{k:08x}" for k in SIZES)
        hits=git("grep","-ilE",pattern,rev,"--","docs/evidence","docs/avcam-map","docs/map/sources").splitlines()
        assert {l.split(":",1)[1] for l in hits}=={SHARD,LOOPS,READERS}
        for path in (LOOPS,READERS):
            evidence=git("show",f"{rev}:{path}").lower()
            for line in evidence.splitlines():
                if any(f"{k:08x}" in line for k in SIZES):
                    assert "(0x63ce06d8,0x63ce06ee)" in line
                    assert not any(f"{k:08x}" in line for k in SIZES if k!=ROW_AT)
        shard=git("show",f"{rev}:{SHARD}").lower()
        mentions=[line for line in shard.splitlines() if any(f"{k:08x}" in line for k in SIZES)]
        assert len(mentions)==1 and "not an mmio page" in mentions[0] and "bl #0x63ce0724" in mentions[0]
        assert not any(f"{k:08x}" in mentions[0] for k in SIZES if k!=WORD)
        revisions.append(rev)
    return {"image":SHA,"exact_rows":{hex(k):v for k,v in SIZES.items()},"prior_refs":revisions}

if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or BASELINES),sort_keys=True))
```
