# E2583 — Exact payload ordering in both three-slot MakerNote histories

Both original MakerNote tail callers return the expected published history fields with separately verified ordering of the short and long records. The scoped evidence supports two S9R changes from **DECOMPILED to SPEC_READY** for the three-slot caller domain.

## Original caller and numerical contract

The two parent suffixes start at `0x63b09494` and `0x63b09578`. Their original getter obtains the history object, the suffix restores the staged parent frame, and the stock tail branch at `0x63b094a0` or `0x63b09584` enters projection at `0x63b00868`. The tail returns to the original continuations `0x63daa6b4` and `0x63daa648` respectively. [E2450](2450-avcam-makernote-parent-field-windows.md) establishes the same frame and tail transfer, and [E2575](2575-avcam-makernote-history-order-and-complete-parent-returns.md) establishes both complete initialized parent routes and the final 552-byte destination. E2583 supplies equivalent private banks and stack live-ins at the observed suffixes. [E2450](2450-avcam-makernote-parent-field-windows.md) · [E2575](2575-avcam-makernote-history-order-and-complete-parent-returns.md)

| History | Original numerical caller sites | Record and key | Serialized output |
| --- | --- | --- | --- |
| Short | BL `0x63b004c0` → `0x63b00340` → `0x63b004c4` | 28 bytes, u32 key at +4, bank count +0xe8 | Five halfwords at destination +0x1b6 per record. The original source modes 0–4 scale the first four halfwords by 1, 2, 4, 8 or 16 for target mode zero, keeping the low halfword. The fifth is copied. |
| Long | BL `0x63b006e0` → `0x63b00570` → `0x63b006e4` | 84 bytes, u32 key at +0, bank count +0x1e8 | Ten halfwords at destination +0x1d4 per record. The original serializes finite float fields, including a field multiplied by 1000, with truncation toward zero for the staged representable domain and low-halfword projection. |

The ordering oracle models the unsigned first-pivot permutation. The left scan advances past keys strictly below the pivot, and the right scan advances past keys strictly above it. Exchanged records follow the resulting partition. The original swaps a two-element partition when its first key is at least its second. Equal keys can therefore change payload order. All thirteen weak orderings of three records use distinct payload fields, so equal output keys cannot hide an incorrect permutation. [E2409](2409-avcam-makernote-ordering-and-metering-history.md) established sorted keys and payload preservation for short records. This replay independently predicts the exact typed permutation for both histories and verifies that the continuing writers serialize that order. [E2409](2409-avcam-makernote-ordering-and-metering-history.md)

For each extraction, 832 observed suffix windows and 832 hook-free controls cross the two suffixes, both banks, and all 16 short/long count pairs. Each sorter returns 832 times in the observed profile, publishes 1,248 sorted records to its caller, and handles 160 calls containing equal keys. The observer checks actual sort arguments, the admitted numeric payload before and after each sort, SP and preserved registers across each BL, and ordered byte writes for both arrays and the terminal float fields. The full destination page, both staged bank records, active selector, outer preserved registers and stack canaries are compared in both guest profiles. The typed payload comparison covers the numeric fields. Padding and constructed type pointers are outside that comparison.

The short native body executes 77 instruction starts and the long body 75. Unvisited starts are associated with the larger-partition branches following the byte-span comparisons against `0x53` for 28-byte records and `0xfb` for 84-byte records. The recursive paths require a strict subpartition of at least three records, which cannot occur when each ordinary caller allocates and admits at most three records total. The corrected index identifies one nonrecursive incoming BL per sorter, from these exact producers, and two self-recursion BLs each. This claim covers the original three-slot MakerNote instances. General sorting of larger arrays and out-of-domain bank counts are outside its scope.

## Fixed-row accounting

| Fixed S9R key | Native entry | Bytes | Prior grade at both pins | Proposed grade |
| --- | --- | ---: | --- | --- |
| `0x63b00342` | `0x63b00340` | 284 | [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED | SPEC_READY |
| `0x63b00572` | `0x63b00570` | 276 | E7020 DECOMPILED | SPEC_READY |

Both `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `04ab1fd6b2bf39258635685c7ff1d049a7c6166e` have one exact ledger owner per key. The separately captured audit checks fixed/native, odd and decimal aliases plus row and decoded-body digests, including historical patch matches. E2409 and [E2413](2413-avcam-photographic-grade-integration.md) expressly retained the short ordering grade. The pre-existing projection and numeric publisher, serializers, and swap helpers have separate credit. The terminal float code at `0x63b002d4` has no separate fixed key within its already booked containing row `0x63b00298`. The resulting proposal is −2 DECOMPILED and +2 SPEC_READY, with zero tag movement. [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) · [E2413](2413-avcam-photographic-grade-integration.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in makernote_history_sort; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `makernote_history_sort.py` | `d8bb937fc479132d49905e467f268bc95c43815cdb04edfb293e33e04044c069` |

## makernote_history_sort.py

```python
"""Replay both original MakerNote tails across the two three-record history sorts."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
GET, PUBLISH, BANK, SELECT = 0x63b0014c, 0x63b00868, 0x643b66f4, 0x64499b65
SHORT, LONG = 0x63b00340, 0x63b00570
FORM = ((0x63b09494,0x63b094a0,0x63daa6b4),(0x63b09578,0x63b09584,0x63daa648))
ROWS = ((SHORT,0x63b00342,284,0x63b00456),(LONG,0x63b00572,276,0x63b00680))
SORTERS = {
    SHORT:(28,0x63b004c0,0x63b004c4,4),
    LONG:(84,0x63b006e0,0x63b006e4,0),
}
CODE = ((GET,0x63b00152),(PUBLISH,0x63b00a2e),(0x63b002d4,0x63b00338),
        (SHORT,0x63b00456),(0x63b0045c,0x63b00542),(LONG,0x63b00680),
        (0x63b00684,0x63b00836),(0x63d98024,0x63d98146),(0x63b00550,0x63b00570),
        (0x63d982e0,0x63d9838e),(0x63d97f78,0x63d97f9c),
        (0x63d97fae,0x63d98012),(0x63dba0dc,0x63dba0e0),
        (0x63d98556,0x63d985b0),(0x63763ce4,0x63763cfa),(0x63763c38,0x63763c4a),
        *((start,branch+4) for start,branch,_ in FORM))
REG = tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
PRESERVED = (*REG[4:12],a.UC_ARM_REG_SP)
DST, STACK = 0x22010000, 0x22011000
SP = STACK+0x800
LEVELS = (0,0x80000000,0xffffffff)
PATTERNS = ((0,0,0),(0,0,1),(0,1,0),(1,0,0),(1,1,0),(1,0,1),(0,1,1),
            (0,1,2),(0,2,1),(1,0,2),(1,2,0),(2,0,1),(2,1,0))


def order(keys):
    """Independent model of the unsigned first-pivot permutation for at most three keys."""
    if len(keys)<2:
        return list(range(len(keys)))
    slots=list(range(len(keys)))
    left,right=0,len(keys)
    pivot=keys[0]
    while left<right:
        left+=1
        while left<right and keys[slots[left]]<pivot:
            left+=1
        while left<right:
            right-=1
            if keys[slots[right]]<=pivot:
                break
        if left<right:
            slots[left],slots[right]=slots[right],slots[left]
    partition=left-1
    slots[0],slots[partition]=slots[partition],slots[0]
    for lo,hi in ((0,partition),(right,len(keys))):
        if hi-lo==2 and keys[slots[lo]]>=keys[slots[lo+1]]:
            slots[lo],slots[lo+1]=slots[lo+1],slots[lo]
    return slots


def records(seed,short_keys,long_keys,initial):
    bank=bytearray((seed*61+i*29)&255 for i in range(0x244))
    bank[0xe8],bank[0x1e8]=len(short_keys),len(long_keys)
    expected=bytearray(initial)
    expected[0x183]=bank[0x18]
    fields=((0x64,1,0),(0x65,1,1),(0x68,3,2),(0x7c,15,4))
    expected[0x184]=sum((bank[off]&mask)<<shift for off,mask,shift in fields)
    expected[0x185]=(expected[0x185]&~7)|(bank[0x78]&3)|((bank[0x6c]&1)<<2)
    expected[0x186:0x1b6]=bank[0x44:0x54]+bank[0x38:0x3c]+bank[0x54:0x64]+bank[0x40:0x44]+bank[0x70:0x78]
    short,long=[],[]
    for i,key in enumerate(short_keys):
        at=0x94+28*i
        mode=(seed+i)%5
        samples=tuple((seed*2701+i*1901+j*697)&65535 for j in range(5))
        pack_into("<II5H",bank,at,mode,key,*samples)
        short.append((bank[at:at+28],(*(v*(1<<mode)&65535 for v in samples[:4]),samples[4])))
    offsets=(0x28,0x2c,0x34,0x38,0x40,0x44,4,0x48,0x50,0x4c)
    for i,key in enumerate(long_keys):
        at=0xec+84*i
        pack_into("<I",bank,at,key)
        fields=tuple(seed*424+i*97+j*23+0.75 for j in range(6))
        fields+=((seed+i*3+1)/8,-seed-i-0.75,seed+i+0.25,-32768-i-0.5)
        for offset,value in zip(offsets,fields):
            pack_into("<f",bank,at+offset,value)
        values=(*fields[:6],fields[6]*1000,*fields[7:])
        long.append((bank[at:at+84],tuple(int(v)&65535 for v in values)))
    stage={}
    for entry,inputs,keys,out in ((SHORT,short,short_keys,0x1b6),(LONG,long,long_keys,0x1d4)):
        slots=order(keys)
        assert [keys[i] for i in slots]==sorted(keys)
        stage[entry]=([blob for blob,_ in inputs],[inputs[i][0] for i in slots])
        for i,j in enumerate(slots):
            words=inputs[j][1]
            pack_into(f"<{len(words)}H",expected,out+i*len(words)*2,*words)
    trailing=(-seed-0.5 if seed%3==0 else seed+0.75,seed*4273+211.5)
    pack_into("<2f",bank,0x1f0,*trailing)
    pack_into("<2H",expected,0x210,*(max(0,int(v))&65535 for v in trailing))
    expected[0x214:0x218]=bank[0x210:0x214]
    return bank,expected,stage


def owned_record(blob,entry):
    if entry==SHORT:
        return bytes(blob[:19]+blob[20:25])
    # The long accessors preserve the three embedded vtable fields at +0x24, +0x30, +0x3c.
    return bytes(blob[:27]+blob[28:33]+blob[40:48]+blob[52:60]+blob[64:84])


class Replay:
    def __init__(self,image,observe):
        self.observe=observe
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        size=(len(image)+4095)&-4096
        vm.mem_map(BASE,size,u.UC_PROT_READ)
        vm.mem_write(BASE,image)
        for page in {p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}:
            vm.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        for page in (DST,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.reg_write(a.UC_ARM_REG_C1_C0_2,0xf00000)
        vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
        self.coverage={entry:set() for entry in SORTERS}
        if observe:
            vm.hook_add(u.UC_HOOK_CODE,self.code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)

    def verify_rows(self,entry,addr,rows):
        vm=self.vm
        width=SORTERS[entry][0]
        for i,expected in enumerate(rows):
            seen=vm.mem_read(addr+width*i,width)
            assert owned_record(seen,entry)==owned_record(expected,entry),(hex(entry),i)

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        if pc==PUBLISH:
            assert tuple(vm.reg_read(r) for r in REG[:2])==(0x64499b66,DST)
        for entry,_,_,end in ROWS:
            if entry<=pc<end:
                self.coverage[entry].add(pc)
            size,site,continuation,_=SORTERS[entry]
            if pc==entry:
                assert vm.reg_read(a.UC_ARM_REG_LR)==continuation|1
                args=tuple(vm.reg_read(r) for r in REG[:3])
                context=tuple(vm.reg_read(r) for r in PRESERVED)
                assert args==(context[-1],len(self.stages[entry][0]),context[-1]+3*size)
                self.verify_rows(entry,args[0],self.stages[entry][0])
                self.context[entry]=context
            if pc==continuation:
                context=self.context.pop(entry)
                assert tuple(vm.reg_read(r) for r in PRESERVED)==context
                self.verify_rows(entry,context[-1],self.stages[entry][1])
                self.returns.append(entry)
        for start,end,stop in FORM:
            if pc==end:
                assert vm.reg_read(a.UC_ARM_REG_LR)==stop|1

    def write(self,vm,access,addr,size,value,_):
        if SP-768<=addr<addr+size<=SP+0x28:
            return
        assert DST+0x183<=addr<addr+size<=DST+0x218,(hex(addr),size)
        if addr>=DST+0x1b6:
            assert size==1
            self.stores.append((addr-DST,value&255))

    def case(self,form,bank_number,seed,short_keys,long_keys):
        start,branch,stop=form
        vm=self.vm
        initial=bytes((seed*19+3*i)&255 for i in range(4096))
        bank,expected,self.stages=records(seed,short_keys,long_keys,initial)
        # Fill the inactive bank with a different valid empty record.
        other=bytearray([0x97])*0x244
        other[0xe8]=other[0x1e8]=0
        vm.mem_write(BANK+0x244*(1-bank_number),bytes(other))
        vm.mem_write(BANK+0x244*bank_number,bytes(bank))
        vm.mem_write(SELECT,bytes((bank_number,)))
        vm.mem_write(DST,initial)
        stack=bytearray([0x53])*4096
        saved=tuple(0x27580000+i for i in range(4,12))
        pack_into("<5I",stack,SP-STACK+0x14,*saved[:4],stop|1)
        vm.mem_write(STACK,bytes(stack))
        for i,r in enumerate(REG):
            vm.reg_write(r,DST if i==4 else 0x27580000+i)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_FPSCR,0)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        self.context,self.returns,self.stores={},[],[]
        vm.emu_start(start|1,stop,count=8000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop and vm.reg_read(a.UC_ARM_REG_SP)==SP+0x28
        assert vm.reg_read(REG[0])==0x244
        assert tuple(vm.reg_read(r) for r in REG[4:12])==saved
        assert vm.mem_read(DST,4096)==expected
        assert vm.mem_read(BANK+0x244*bank_number,len(bank))==bank
        assert vm.mem_read(BANK+0x244*(1-bank_number),len(other))==other
        assert vm.mem_read(SELECT,1)==bytes((bank_number,))
        assert vm.mem_read(STACK,SP-STACK-768)==stack[:SP-STACK-768]
        assert vm.mem_read(SP+0x28,4096-(SP+0x28-STACK))==stack[SP+0x28-STACK:]
        if self.observe:
            assert not self.context and self.returns==[SHORT,LONG]
            spans=((0x1b6,10*len(short_keys)),(0x1d4,20*len(long_keys)),(0x210,8))
            assert self.stores==[(i,expected[i]) for start,width in spans for i in range(start,start+width)]
        return sha256(expected).hexdigest()


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    expected_calls={SHORT:(0x63b003e0,0x63b0042a,0x63b004c0),
                    LONG:(0x63b0060a,0x63b00654,0x63b006e0)}
    rows={}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,key,size,end in ROWS:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
            assert db.execute("select site_va from call_edge where callee_va=? order by site_va",(entry,)).fetchall()==[(site,) for site in expected_calls[entry]]
            body=image[entry-BASE:end-BASE]
            blob=image[key-BASE:key-BASE+size]
            assert image.count(blob)==image.count(body)==1
            rows[hex(key)]={"entry":hex(entry),"index_size":size,
                            "row_sha256":sha256(blob).hexdigest(),"body_sha256":sha256(body).hexdigest()}
    links=tuple((branch,PUBLISH,"b.w") for _,branch,_ in FORM)
    links+=tuple((site,entry,"bl") for entry,sites in expected_calls.items() for site in sites)
    for site,entry,kind in links:
        decoded,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert (decoded.mnemonic,decoded.op_str)==(kind,f"#{entry:#x}")
    return rows


def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    observed,control=(Replay(image,observe) for observe in (True,False))
    counts=Counter()
    digest=sha256()
    for form,bank,ns,nl,i in product(FORM,range(2),range(4),range(4),range(len(PATTERNS))):
        j=(i+ns+3*nl)%len(PATTERNS)
        short_keys=tuple(LEVELS[k] for k in PATTERNS[i][:ns])
        long_keys=tuple(LEVELS[k] for k in PATTERNS[j][:nl])
        fixture=(form,bank,(i+2*ns+7*nl)&31,short_keys,long_keys)
        result=observed.case(*fixture)
        assert result==control.case(*fixture)
        counts.update(windows=1,hook_free_windows=1,short_returns=1,long_returns=1,
                      short_records=ns,long_records=nl,short_ties=int(len(set(short_keys))<ns),
                      long_ties=int(len(set(long_keys))<nl))
        digest.update(repr((fixture,result)).encode()+b"\n")
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for entry,key,size,end in ROWS:
        ops={op.address for op in md.disasm(image[entry-BASE:end-BASE],entry)}
        rows[hex(key)]["ordinary_starts"]=len(observed.coverage[entry])
        rows[hex(key)]["unvisited_starts"]=[hex(pc) for pc in sorted(ops-observed.coverage[entry])]
    print(json.dumps({"image":IMAGE_SHA256,"index":logical,"rows":rows,"counts":dict(counts),
                      "case_sha256":digest.hexdigest()},sort_keys=True,indent=2))


if __name__=="__main__":
    main(*sys.argv[1:])
```
