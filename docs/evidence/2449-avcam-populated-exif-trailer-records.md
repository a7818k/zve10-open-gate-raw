# E2449 — Combined populated EXIF trailer replay

Two original ILCE-6400 v2.00 EXIF trailer writers return with populated type-zero and type-two face lists. The replay starts at the native entries `0x63d9ef0a` and `0x63d9f3e8` with private records and the diagnostic mask required by the original score reporter. All 32 calls per extraction return to the harness sentinel, 16 per writer. The corpus crosses four positive source and target dimension pairs, one- and two-record circular lists, and reversed placement and type order. Type-two fixtures provide positive, in-frame rectangles and signed interpolation inputs.

The oracle compares all 390 destination bytes. It checks the count, preserved prefix fields, inactive slots, both coordinate groups at slot offsets +12 and +20, and the fields at +28 and +30 through +36. Coordinates use E2273's rounded per-axis scaling in y0, x0, y1, x1 order, or E2271's all-ones groups for type zero. Group and marker fields follow E2271. Under the staged angle of 12 and threshold of 20, type two writes 0x80 at slot +28. The score uses integer interpolation over the E1872 stock knots, or the sentinel 255 for type zero.

Each extraction verifies 48 records, 48 emitted boxes, 192 coordinate divisions and 24 original score and masked reporter calls. The verifier checks cursor traversal, the final node in r0, preservation of r4–r11 and SP, unchanged source pages, and the destination and stack canaries. Each case records instruction addresses, widths and hit counts, an ordered trace hash, ordered destination writes, inputs and final output bytes. The original code executes within the permitted address ranges and a 30,000-instruction budget per call.

## Geometry dispatch

For populated lists, flag bit 1 enables a virtual call at `0x63d9efb8` or `0x63d9f494` before the writer checks the type byte. Both writers take the item's vtable and call slot +0x18. The stock consumer at `0x63b05890` copies four halfwords from offsets +4 through +0xa of the returned object. This establishes the consumer layout. The concrete vtable and the producer of those halfwords remain unresolved.

The direct-entry fixtures set flags 0xc0/0x0b and bit 0 at output +0x4c. They exercise the route with the virtual call disabled and verify that the first eight bytes of each slot are zero in that configuration. E1868's zero-face prefix writes 0xd2 to the first flag byte, setting bit 1. E2451 observes that dispatch on the exact populated wrappers. The direct-entry returns apply to the staged flags, records and angle condition. Other flag combinations and producer ownership remain open.

## Grade

This evidence adds zero credits. The existing S9R grades remain DECOMPILED for `0x63d9ef0a` (1,186 indexed bytes) and `0x63d9f3e8` (1,180 indexed bytes).

## Reproduction

Save the accompanying verifier as `replay2449.py` in a temporary directory designated by `PACKET`. Use assertion-enabled Python and Unicorn 2.1.4. Set `IMAGE_A` and `IMAGE_B` to two independently extracted ILCE-6400 v2.00 stock ORIL files. Each is 16,674,456 bytes, loaded at `0x635c6000`, with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/replay2449.py" "$IMAGE_A" > "$PACKET/receipt-2449-a.json"
python -B "$PACKET/replay2449.py" "$IMAGE_B" > "$PACKET/receipt-2449-b.json"
cmp "$PACKET/receipt-2449-a.json" "$PACKET/receipt-2449-b.json"
shasum -a 256 "$PACKET/receipt-2449-a.json"
```

The two byte-identical receipts have SHA-256 `d51b539081e395a6fdde6cde978c964bf719a84788b3139bedf3daa044c2a53d`.

## replay2449.py

```python
"""Replay both stock EXIF trailer writers with populated private lists."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack,pack_into,unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
FIRST,SECOND=0x63d9ef0a,0x63d9f3e8
HEAD_A,HEAD_B,STEP_A,STEP_B=0x63d9cd8e,0x63d9f3ba,0x63d9eefe,0x63d9f3dc
TRAILERS={FIRST:(0x21c,HEAD_A,STEP_A,0x4d,0x4c),SECOND:(0xa8,HEAD_B,STEP_B,0x4b,0x4a)}
CTX,NODES,ITEMS,OUT,STACK,RET=(0x10000000+i*4096 for i in range(6))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE=((FIRST,0x63d9f3a6),(SECOND,0x63d9f882),(0x63d9cd5a,0x63d9cd68),
      (0x63d9cd74,0x63d9cd9c),(0x63d9eee2,FIRST),(0x63d9f3a6,SECOND),
      (0x63b08c74,0x63b08c7a),(0x63b08c96,0x63b08ca2),
      (0x63b08cac,0x63b08cb2),(0x63b08cce,0x63b08cda),
      (0x63b08c3c,0x63b08c42),(0x63b08c5e,0x63b08c6a),
      (0x63ab877c,0x63ab8898))
FORBIDDEN={0x63d9efb8,0x63d9f494}
MOVES={STEP_A,STEP_B}
PRE,STEP,DIV=0x63d9cd68,0x63d9cd5a,0x635d9da0
COORDS={FIRST:((0x24,0x26,0x2a,0x2c),(0x34,0x36,0x3a,0x3c),(0x38,0x3e)),
        SECOND:((0x22,0x24,0x28,0x2a),(0x32,0x34,0x38,0x3a),(0x36,0x3c))}
CODE+=((PRE,0x63d9cd74),(DIV,0x635da022))
SCORE, LOGGER, TABLE = 0x63b0a084, 0x63dac866, 0x63e69a2c
SLOT, MASK = 0x645a5c6c, 0x643b64d8
IMAGE_READS = ((TABLE,TABLE+80), *((a,a+4) for a in (
    0x63b0a100,0x63b0a104,0x63b0a108,0x63b1bde8,0x63b1bdec,SLOT,MASK+0xe0,MASK+0xe4)))
CODE += ((SCORE,0x63b0a0fe),(0x635d9b28,DIV),(LOGGER,0x63dac87a),
         (0x63dac88a,0x63dac88e),(0x63b1bdc4,0x63b1bde8))
HEADS={HEAD_A,HEAD_B}


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


class Replay:
    def __init__(self,image):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        for page in {a for lo,hi in CODE for a in range(lo&~4095,(hi+4095)&~4095,4096)}:
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
        assert unpack_from("<I", image, SLOT-BASE)[0] == MASK
        for page in {TABLE & -4096, SLOT & -4096, MASK & -4096}:
            vm.mem_map(page,4096,u.UC_PROT_READ)
            if page != MASK & -4096:
                vm.mem_write(page,image[page-BASE:page-BASE+4096])
        vm.mem_write(MASK+0xe0,pack("<2I",0x800,0x52000))
        for page in (CTX,NODES,ITEMS,OUT,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page in (OUT,STACK) else 0))
        vm.mem_map(RET,4096,u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_CODE,self.code)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,self.access)

    def word(self,address):
        return unpack_from("<I",self.vm.mem_read(address,4))[0]

    def code(self,_,pc,width,__):
        assert pc not in FORBIDDEN and any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        self.pcs.append((pc,width))
        addr=self.vm.reg_read(R[0])
        if pc==DIV and self.vm.reg_read(arm.UC_ARM_REG_LR) >= FIRST:
            self.divisions.append((addr,self.vm.reg_read(R[1])))
        if pc in HEADS:
            self.events.append((pc,addr))
        if pc in (0x63d9f36e,0x63d9f84a):
            new_cursor=self.word(self.vm.reg_read(arm.UC_ARM_REG_SP)+0x28)
            self.events.append((pc,addr,new_cursor))
        if pc in MOVES:
            self.events.append((pc,self.word(addr)))
            assert self.vm.reg_read(R[1])==0

    def access(self,_,kind,addr,n,value,__):
        if SP-0x200<=addr<addr+n<=SP:
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*self.allowed,*IMAGE_READS)),(hex(addr),n,hex(self.pcs[-1][0]))
            if NODES<=addr<NODES+4096:
                self.node_reads.append((addr,n))
        else:
            assert OUT<=addr<addr+n<=OUT+390,(hex(addr),n,hex(self.pcs[-1][0]))
            assert 0x30<=addr-OUT<addr+n-OUT<=0x32 or addr>=OUT+94
            self.output_writes.append((addr-OUT,n,value&((1<<(8*n))-1)))

    def run(self,entry,args,fixtures,allowed,stack_seed=()):
        vm=self.vm
        self.events,self.node_reads,self.output_writes,self.divisions,self.pcs=[],[],[],[],[]
        pattern=b"\xa5"*4096
        for page in (CTX,NODES,ITEMS,OUT,STACK):
            vm.mem_write(page,pattern)
        for addr,raw in (*fixtures,*stack_seed):
            vm.mem_write(addr,raw)
        self.allowed=allowed
        for i,reg in enumerate(R):
            vm.reg_write(reg,0xabcd0000+i)
        for reg,arg in zip(R,args):
            vm.reg_write(reg,arg)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
        vm.emu_start(entry|1,RET,count=30000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in R[4:12]]==[0xabcd0000+i for i in range(4,12)]
        for page in (CTX,NODES,ITEMS):
            expected=bytearray(pattern)
            for addr,data in fixtures:
                if page<=addr<page+4096:
                    expected[addr-page:addr-page+len(data)]=data
            assert vm.mem_read(page,4096)==expected
        assert vm.mem_read(OUT+390,32)==pattern[:32]
        assert vm.mem_read(STACK,0x600)==pattern[:0x600] and vm.mem_read(SP+4,0x7fc)==pattern[:0x7fc]
        return vm.reg_read(R[0]),bytes(vm.mem_read(OUT,390))


def make_list(n,head,layout):
    positions=(0x280,0x80,0x160,0x400,0x100,0x220,0x4e0,0x340)
    nodes=[NODES+i for i in (positions if layout==0 else positions[::-1])[:n]]
    fixtures=[(head,pack("<3I",nodes[0],nodes[-1],n))]
    for i,node in enumerate(nodes):
        after=nodes[i+1] if i<n-1 else head
        before=nodes[i-1] if i else head
        fixtures.append((node,pack("<3I",after,before,ITEMS+i*0x80)))
    return nodes,fixtures


def replay(image):
    vm=Replay(image)
    counts=Counter()
    cases=[]
    knots, values=zip(*(unpack_from("<hB",image,TABLE-BASE+4*i) for i in range(20)))

    def score(x):
        i=bisect_right(knots,x)
        if i in (0,len(knots)):
            return values[0 if i==0 else -1]
        span=knots[i]-knots[i-1]
        delta=(x-knots[i-1])*(values[i]-values[i-1])
        return values[i-1]+(2*delta+span)//(2*span)
    shapes=((320,240,320,240),(641,481,480,360),(4096,2160,640,480),(1023,769,320,240))
    for writer,n,layout,shape in product(TRAILERS,(1,2),(0,1),shapes):
        flag=0xc0
        offset,head_func,step_func,kind_offset,mark_offset=TRAILERS[writer]
        head=CTX+offset
        nodes,fixtures=make_list(n,head,layout)
        source_w,source_h,target_w,target_h=shape
        fixtures.append((CTX+0x100,pack("<hH",1800,20)))
        fixtures.append((CTX+0x10,pack("<2H",source_w,source_h)))
        output=bytearray((i*11+37)&255 for i in range(390))
        output[0x20:0x22]=bytes((flag,11))
        output[0x4c]=1
        fixtures.append((OUT,bytes(output)))
        output[94:]=bytes(296)
        output[0x30:0x32]=pack("<H",n)
        expected_divisions=[]
        fields=[]
        records=[]
        for i in range(n):
            item=bytearray(b"\x57"*0x50)
            kind=2 if i==layout or n==1 and layout==0 else 0
            group=(i+layout+1)%3
            marker=(2*i+layout+1)%3
            score_offset=kind_offset-13
            raw_score=(0,1400,-1100,300)[shapes.index(shape)]+i*33
            item[kind_offset]=kind
            item[4]=group
            pack_into("<h",item,kind_offset-3,12)
            item[mark_offset]=marker
            pack_into("<h",item,score_offset,raw_score)
            slot=94+37*i
            output[slot+30:slot+37]=bytes((
                0x80|(group<<4),(0,0x81,0x80)[marker],group+1 if group else 0,
                4,0,1,score(raw_score) if kind==2 else 255))
            output[slot+28]=0x80 if kind==2 else 0
            records.append(dict(kind=kind,group=group,marker=marker,raw_score=raw_score,boxes=[]))
            fields.append(kind_offset)
            groups=COORDS[writer]
            for j,offsets in enumerate(groups[:2]):
                width,height=17+i+2*j,23+2*i+j
                x,y=(source_w//3+i*7+j*5),(source_h//3+i*7+j*5)
                assert x+width<=source_w and y+height<=source_h
                coords=(x,y,x+width,y+height)
                for off,value in zip(offsets,coords,strict=True):
                    pack_into("<H",item,off,value)
                    fields.append(off)
                records[-1]["boxes"].append(coords)
                if kind==2:
                    numerators=[v*t+src//2 for v,t,src in zip(
                        coords,(target_w,target_h)*2,(source_w,source_h)*2,strict=True)]
                    quotients=[a//b for a,b in zip(numerators,(source_w,source_h)*2,strict=True)]
                    expected_divisions.extend(zip(numerators,(source_w,source_h)*2,strict=True))
                    start=slot+12+8*j
                    output[start:start+8]=pack("<4H",quotients[1],quotients[0],quotients[3],quotients[2])
                    counts["boxes"]+=1
                else:
                    start=slot+12+8*j
                    output[start:start+8]=b"\xff"*8
                if j==1:
                    pack_into("<H",item,groups[2][0],width)
                    pack_into("<H",item,groups[2][1],height)
                    fields.extend(groups[2])
            fixtures.append((ITEMS+i*0x80,bytes(item)))
        widths={4:1,kind_offset-3:2,mark_offset:1,score_offset:2,kind_offset:1,**{o:2 for o in set(fields) if o!=kind_offset}}
        allowed=((CTX+0x10,CTX+0x14),(head,head+12),(OUT+0x20,OUT+0x22),
                 (OUT+0x4c,OUT+0x4d),(OUT+94,OUT+390),(SP,SP+4),(CTX+0x100,CTX+0x104),
                 *((node,node+12) for node in nodes),
                 *((ITEMS+i*0x80+off,ITEMS+i*0x80+off+width)
                   for i in range(n) for off,width in widths.items()))
        ret,actual=vm.run(writer,(CTX,OUT,target_w,target_h),fixtures,allowed,[(SP,pack("<I",CTX+0x100))])
        assert ret==nodes[-1] and actual==output,(
            hex(writer),n,flag,shape,[(i,a,b) for i,(a,b) in enumerate(zip(actual,output)) if a!=b])
        after_step=0x63d9f36e if writer==FIRST else 0x63d9f84a
        assert vm.events==[event for old,new in zip(nodes,[*nodes[1:],head],strict=True)
                           for event in ((head_func,head),(step_func,old),(after_step,old,new))]
        assert vm.divisions==expected_divisions
        assert [(p,w) for p,w in vm.node_reads if any(p==node for node in nodes)]==[(p,4) for p in nodes]
        counts[hex(writer)]+=1
        counts["nodes"]+=n
        score_calls=sum(record["kind"]==2 for record in records)
        for pc in (SCORE,LOGGER,0x63dac88a,0x63b0a0fc):
            assert sum(a==pc for a,_ in vm.pcs)==score_calls
        counts["score_calls"]+=score_calls
        coverage=Counter(f"{pc:#x}/{width}" for pc,width in vm.pcs)
        cases.append(dict(entry=hex(writer),shape=shape,order=nodes,records=records,
                          return_r0=ret,return_pc=hex(RET),return_sp=hex(SP),
                          output=actual.hex(),ordered_writes=vm.output_writes,
                          coordinate_divides=vm.divisions,instruction_hits=dict(coverage),
                          instruction_trace_sha256=sha256(b"".join(pack("<IB",*op) for op in vm.pcs)).hexdigest()))
    return dict(image_sha256=SHA,counts=counts,cases=cases)


def main():
    if not __debug__:
        raise RuntimeError("Run with Python assertions enabled")
    if len(sys.argv) != 2:
        raise SystemExit("Usage: python replay2449.py IMAGE")
    print(json.dumps(replay(stock(sys.argv[1])), sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
```
