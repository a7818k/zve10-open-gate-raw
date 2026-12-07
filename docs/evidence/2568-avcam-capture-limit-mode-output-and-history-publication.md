# E2568 — Capture limiter output fields and history publication

The capture limiter at `0x639a33cc` chooses which fields of a caller-owned output record to change and whether to copy the results into calibration history. [E2547](2547-avcam-yc-capture-classifier-and-pair-publication.md) verified the Boolean classifier and [E2543](2543-avcam-lim28-capture-threshold-decision-and-publication.md) verified the three-state decision it calls. This record follows the enclosing 252-byte fixed function at all four original call sites, including its own independent threshold test and final publication. It promotes its [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED grade to SPEC_READY for the documented ordinary inputs.

| High nibble of request +0x34 | Mode word at +0x30 | Effect on byte +0 and word +4 |
| --- | --- | --- |
| 0 | 1 | Store the E2547 Boolean result at +0. Preserve +4. |
| 0 | 2 | Clear +0. Preserve +4. |
| 0 | 3 | Store the E2543 result, 0, 1 or 2, at +4. Preserve +0. |
| 0 | 4 | Clear both fields. |
| 1 or 2 | Any | Write zero or one, respectively, to both fields. |
| 3–15 | Any | Preserve both fields. |

With a zero high nibble, the routine subtracts one from the full mode word and tests the result as unsigned. Values outside 1–4 then enter the separate diagnostic block. The ordinary child calls consume the low nibble independently of this high-nibble rule.

The owner always writes a third byte at +0x14. It selects calibration byte +0x11 only when request byte +0x2f is exactly one, the unsigned halfword at request +0x0e is at most calibration halfword +2, and the unsigned halfword at request +0x10 exceeds calibration halfword +0. All other cases copy calibration byte +0x10. The prepared calibration publishes distinguishable values 0xd4 and 0x91. Fixing both calibration thresholds at 300 and 800 distinguishes equality from a strict comparison on each field.

History publication is enabled by configuration byte +0x1c bit 0 or by exact byte value 6 at +0x1f. Modes 1 and 2 copy output +0 and +0x14 to history +0x2fe2/+0x2fe3. Mode 3 copies the low byte of output +4 and the side byte to +0x2f72/+0x2f73. Other modes copy both result fields and the side byte twice, in the order +0x2fe2, +0x2f72, +0x2fe3, +0x2f73. The fixtures seed +4 with 0x1234fedc, so a preserved word yields byte 0xdc on that path. The program also checks the separate history writes by the E2543 child. On a child call r0 retains the numerical result, and on the remaining routes it retains the incoming output pointer.

The calls at `0x639a4acc` and `0x639a4c8e` each pass output SP+8 and request SP+0x64. The calls at `0x63d4691c` and `0x63d4694e` pass an external output held in r4 and a request at SP. Every replay executes the original argument setup, genuine BL and original return to the next instruction. The corpus covers all 16 high nibbles, full-word mode examples 0x10001 and 0x80000001, both independent history gates and distinct pre-existing output values. On non-overridden child calls the prepared classifier evaluates its piecewise threshold and the decision routine evaluates its mode-5 thresholds. The original subroutines run continuously through their returns. E2543 and E2547 cover the broader independent numerical inputs of both children.

Per extraction, each of the four sites gives 3,729 traced returns and 3,729 matching hook-free returns. All 92 ordinary owner instructions and all 23 admitted explicit conditional edges execute. The observer checks child arguments and returns and 13,772 ordered stores per site. The hook-free controls check final destination and history pages, input preservation, SP and r4–r11. The corrected index and historical fixed ledgers at `3f861ca7` and `ce54bbd2` show one pre-existing DECOMPILED owner. Neither child receives additional credit. The tests stage the caller records and calibration and stop before the caller's next operation. Physical calibration production remains unmeasured.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in capture_limit_outputs; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `capture_limit_outputs.py` | `2250e9455abda0b240e18843c77c5b7745e397e8c34c58738d881bafcf59f491` |

## capture_limit_outputs.py

```python
"""Reproduce the stock four-caller capture limiter and its numerical outputs."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys
import unicorn as u
from unicorn import arm_const as arm
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index

BASE, OWNER = 0x635c6000,0x639a33cc
CL,DECISION = 0x639a397c,0x639a3b38
TABLE,FLAGS,HISTORY = 0x64429648,0x6433bc70,0x6435cc38
LOCK,LUT = 0x6452e60c,0x63f2cdf8
SP,EXTERNAL = 0x21400600,0x21402200
REG=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]
ROUTES=((0x639a4934,0x639a4acc),(0x639a4934,0x639a4c8e),
        (0x63d468fc,0x63d4691c),(0x63d46924,0x63d4694e))
LOCAL=((OWNER,0x639a33f4),(0x639a33f8,0x639a3412),(0x639a341a,0x639a34b4))
CHILD=((CL,0x639a3b26),(DECISION,0x639a3bc0),(0x639a3bce,0x639a3ca6),
       (0x63d427a8,0x63d427fa),(0x63798294,0x637982a4),(0x635d9da0,0x635da034))

def page(x):
    return x&~4095

def fixtures():
    # The upper request nibble selects the owner policy. With its override
    # disabled, only modes 1 through 4 skip the mode diagnostic.
    for high in range(16):
        modes=(1,2,3,4) if high==0 else (0,1,2,3,4,0x10001,0x80000001)
        for mode,gate,tail in product(modes,(0,1,2),range(7)):
            low=(0,1,2,15)[tail%4]
            yield high,mode,gate,low,tail,(tail+gate+mode)%5
    # Exercise an original child beyond the low-nibble override, then vary
    # both comparisons independently on the enclosing publication route.
    for mode,gate,low,tail,scene in product((1,3),(0,1,2),(0,1,2,3),range(12),range(5)):
        yield 0,mode,gate,low,tail,scene

def records(f):
    high,mode,gate,low,tail,scene=f
    req=bytearray(0x38); cfg=bytearray(0x42); table=bytearray(0x1ee)
    pack_into('<I',req,0x30,mode)
    req[0x34]=16*high+low
    # +0x2f is an exact-byte-one gate. The original owner compares +0xe
    # against calibration +2, then +0x10 against calibration +0.
    gate_byte,y,x=((1,300,800),(1,301,801),(1,299,799),(1,300,801),
                   (0,300,801),(2,299,802),(1,299,4096),
                   (1,399,901),(1,400,901),(1,401,901),(1,899,4095),(1,65535,65535))[tail]
    req[0x2f]=gate_byte
    measure=(39,40,47,50,51)[scene]
    pack_into('<I',req,0,5);pack_into('<3H',req,0xc,measure,y,x)
    pack_into('<HH',table,0,800,300)
    # E2543's mode-5 thresholds H,S,L,M.
    for off,value in ((12,50),(14,10),(26,16),(28,6)):
        pack_into('<H',table,off,value)
    table[0x10:0x12]=b'\x91\xd4'
    # E2547's ordinary piecewise threshold and the two three-entry result rows.
    pack_into('<HH',table,0x30,900,700)
    pack_into('<3H',table,0x1d8,900,400,200)
    for off,value in zip((0x75,0x76,0x77,0x7d,0x7e,0x7f),(0,1,0,1,0,1),strict=True):
        table[off]=value
    cfg[0x1c]=0x81 if gate==1 else 0x80
    cfg[0x1f]=6 if gate==2 else 7
    return bytes(req),bytes(cfg),bytes(table),(x,y,measure,gate_byte)

def model(f,measurements,output,hist_base):
    high,mode,gate,low,_,_=f
    x,y,measure,gate_byte=measurements
    events=[]; children=[]; ret=output
    byte0=0xa7; word4=0x1234fedc
    def write(address,width,value):
        events.append((address,width,value))
    if high in (1,2) or (high==0 and mode==4):
        byte0=word4=int(high==2)
        write(output,1,byte0);write(output+4,4,word4)
    elif high==0 and mode==2:
        byte0=0
        write(output,1,byte0)
    elif high==0 and mode==1:
        if low in (1,2):
            byte0=low-1
        else:
            if x>900:
                region=0
                # The native upper segment is anchored at x=4096, with a
                # negative coordinate difference and truncation toward zero.
                threshold=900 if x>4095 else 900-((4096-x)*500//(4096-900))
            elif x>700:
                region=1
                threshold=400-((900-x)*200//200)
            else:
                region=2;threshold=200
            byte0=(0,1,0,1,0,1)[region+3*(y<=threshold)]
        children.append((CL,byte0)); ret=byte0; write(output,1,byte0)
    elif high==0 and mode==3:
        if low in (1,2):
            word4=low-1
        else:
            word4=1 if measure>=50 or y<=16 else (2 if measure>=40 or y<=22 else 0)
            if gate:
                for i,value in enumerate((50,10,16,6)): write(hist_base+0x7a+2*i,2,value)
                write(hist_base+0x82,1,word4)
        children.append((DECISION,word4)); ret=word4; write(output+4,4,word4)
    side=0xd4 if gate_byte==1 and y<=300 and x>800 else 0x91
    write(output+0x14,1,side)
    if gate:
        if mode in (1,2):
            write(hist_base+0xe2,1,byte0);write(hist_base+0xe3,1,side)
        elif mode==3:
            write(hist_base+0x72,1,word4&255);write(hist_base+0x73,1,side)
        else:
            write(hist_base+0xe2,1,byte0);write(hist_base+0x72,1,word4&255)
            write(hist_base+0xe3,1,side);write(hist_base+0x73,1,side)
    return events,children,ret

def run(image,site,observed,pcs,required_edges):
    start,stop=site-4,site+4
    first=site in (0x639a4acc,0x639a4c8e)
    output,request=(SP+8,SP+0x64) if first else (EXTERNAL,SP)
    hist=HISTORY+0x2f00
    code=(*LOCAL,*CHILD,(start,stop))
    executable={page(p) for lo,hi in code for p in range(lo,hi,2)}
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    for p in executable|{page(a) for a in (LUT,0x645a8420,0x645a39c8,0x645a6094)}:
        vm.mem_map(p,4096,5 if p in executable else 1);vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SP,EXTERNAL,FLAGS,TABLE,LOCK,hist):
        vm.mem_map(page(p),4096,3)
    seen=set(); edges=set(); visits=[]; returns=[]; writes=[]; prior=None
    def instruction(cpu,pc,width,_):
        nonlocal prior
        assert any(lo<=pc<pc+width<=hi for lo,hi in code),hex(pc)
        if pc in pcs:
            seen.add(pc);edges.add((prior,pc))
        prior=pc
        if pc==OWNER:
            assert [cpu.reg_read(r) for r in REG[:2]]==[output,request]
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==site+5
        if pc in (CL,DECISION):
            assert cpu.reg_read(REG[0])==request
            visits.append(pc)
        if pc in (0x639a33fe,0x639a340e):
            returns.append(cpu.reg_read(REG[0]))
    def memory(_,kind,address,width,value,__):
        if SP-160<=address<address+width<=SP: return
        writes.append((address,width,value%2**(8*width)))
    if observed:
        vm.hook_add(u.UC_HOOK_CODE,instruction);vm.hook_add(u.UC_HOOK_MEM_WRITE,memory)
    digest=sha256();counts=Counter()
    for f in fixtures():
        req,flags,table,m=records(f)
        regions={p:bytearray([0xac])*4096 for p in (page(SP),page(EXTERNAL),page(hist))}
        def put(address,content):
            buf=regions[page(address)]; ix=address%4096;buf[ix:ix+len(content)]=content
        put(request,req);put(output,b'\xa7');put(output+4,(0x1234fedc).to_bytes(4,'little'))
        for p,data in regions.items(): vm.mem_write(p,bytes(data))
        for p,data in ((FLAGS,flags),(TABLE,table),(LOCK+0x19,b'\0\0')): vm.mem_write(p,data)
        regs=[0x77220000+i for i in range(13)]
        if not first: regs[4]=output
        vm.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        for reg,initial in zip(REG,regs,strict=True): vm.reg_write(reg,initial)
        vm.reg_write(arm.UC_ARM_REG_SP,SP);vm.reg_write(arm.UC_ARM_REG_LR,0x11110001)
        expected,child,ret=model(f,m,output,hist)
        prior=None;visits.clear();returns.clear();writes.clear()
        vm.emu_start(start|1,stop,count=800)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(REG[0])==ret,(f,vm.reg_read(REG[0]),ret)
        assert [vm.reg_read(r) for r in REG[4:12]]==regs[4:12]
        if observed:
            assert list(zip(visits,returns,strict=True))==child
            assert writes==expected,(f,writes,expected)
        for address,width,value in expected:
            put(address,value.to_bytes(width,'little'))
        for p,data in regions.items():
            if p==page(SP):
                offset=SP-p
                assert vm.mem_read(p,offset-160)==data[:offset-160]
                assert vm.mem_read(SP,4096-offset)==data[offset:]
            else: assert vm.mem_read(p,4096)==data
        assert vm.mem_read(FLAGS,len(flags))==flags and vm.mem_read(TABLE,len(table))==table
        counts['returns']+=1;counts['stores']+=len(expected)
        for child_entry,result in child:
            counts[f'{child_entry:x}_return_{result}']+=1
        digest.update(repr((f,expected,ret)).encode())
    if observed: assert pcs==seen and required_edges<=edges,(pcs-seen,required_edges-edges)
    return dict(counts=counts,sha256=digest.hexdigest())

def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert __debug__ and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size,region from function where va in (?,?)',(OWNER,OWNER+1)).fetchall()==[(OWNER,252,'code')]
        assert db.execute('select caller_va,site_va from call_edge where callee_va=? order by site_va',(OWNER,)).fetchall()==list(ROUTES)
    for a,v in ((0x645a8420,FLAGS),(0x645a39c8,TABLE),(0x645a6094,HISTORY)):
        assert unpack_from('<I',image,a-BASE)[0]==v
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB);instructions=[]
    for lo,hi in LOCAL: instructions.extend(md.disasm(image[lo-BASE:hi-BASE],lo))
    pcs={i.address for i in instructions};edges=set()
    for i in instructions:
        if i.mnemonic in ('beq','bne','blo','bhi','bls','blt','ble'):
            edges.update((i.address,n) for n in (int(i.op_str.lstrip('#'),16),i.address+i.size) if n in pcs)
    results={}
    for _,site in ROUTES:
        obs=run(image,site,True,pcs,edges)
        assert obs==run(image,site,False,pcs,edges)
        results[hex(site)]=obs
    print(json.dumps(dict(stock=IMAGE_SHA256,index=logical,ordinary_pcs=len(pcs),conditional_edges=len(edges),
                          sites=results),indent=2,sort_keys=True))
if __name__=='__main__':
    main(*sys.argv[1:])
```
