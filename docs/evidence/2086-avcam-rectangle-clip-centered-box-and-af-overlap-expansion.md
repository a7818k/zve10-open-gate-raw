# E2086 — Rectangle clipping, centered box and AF overlap expansion

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected function index assigns these exact S9R entries.

| Entry | Size | Original incoming call |
| --- | ---: | --- |
| `0x63dac2c4` | 74 | `0x63b0ceaa` in `0x63b0ce00`, `0x63da3230` in `0x63da3106` |
| `0x63da5ac0` | 104 | `0x63da5c40` in `0x63da5b6c` |
| `0x63b0ce00` | 204 | `0x63da5008` in `0x63da4ea0` |

The clip and centered-box owners both call the same original clipping helper at `0x63dac244`. The AF overlap owner calls the complete clip. Original PC-relative instructions in the angle report resolve the exact string `ExpandJudgeAfareaOverlapArea angle:%d`. E2082 provides related original FC rectangle-preparation context. Neither these three owners nor their grade proposals duplicate E2082.

The supplied-rectangle adapter takes a source record with signed halfword origins and unsigned halfword extents at +4, +6, +8 and +0xa. On each axis, a negative origin is added to the extent with low-halfword packing and the origin becomes zero. The original then compares the nonnegative origin plus the packed extent to the frame limit. If the sum exceeds the limit, it stores the low halfword of limit minus origin as the extent. This preserves a hardware-independent numeric distinction on disjoint rectangles. A fully left-disjoint rectangle can first wrap its extent and then clip to the entire axis. A start beyond the right edge retains that start and can write a wrapped unsigned extent. Zero extents on an in-bounds origin remain zero. The original stores the four halfwords into a separate destination, preserves its leading word and leaves r0 equal to the address of its temporary stack record.

The centered-box adapter takes unsigned halfword centers and limits from separate records. On each axis, it interprets the low halfword of `center − 10` as signed and clamps it to at least zero. If the resulting origin plus 20 exceeds the limit, the first pass substitutes `limit − 20` as the origin. The second pass applies the supplied-rectangle axis rule above to that origin and extent 20. The ordinary in-bounds result is a 20-pixel interval shifted into the frame. Limits below 20 instead yield origin zero and extent equal to the limit, including an empty axis at limit zero. For ordinary centers beyond the frame, it shifts the box to the far edge. At unsigned halfword boundaries, the signed interpretation of the subtracted center can instead send the box to the near edge. The stock constructor writes the output's leading word and returns the destination pointer.

For AF overlap expansion, let `mx = floor(width × horizontal_factor / 16)` and `my = floor(height × vertical_factor / 16)`. Selector 0 expands both horizontal ends by `mx` and the lower vertical end by `my`. Selector 1 expands both vertical ends by `mx` and the right horizontal end by `my`. Selector 2 keeps the same vertical expansion and extends the left horizontal end by `my`. The original clips the expanded rectangle, publishes four halfwords into the input record and restores the original object pointer in r0. The alternate angle report is outside this replay.

The 1,246 complete native returns include 640 supplied clips, 363 centered boxes and 243 AF expansions, with 6,799 ordered destination writes. Added axis fixtures cover fully disjoint rectangles in both directions, zero extents and limits, small frames, out-of-frame centers and the signed and unsigned halfword boundaries. They vary each axis independently with a noninterfering opposite axis. The verifier checks the original returns, stack and saved registers, bounded reads, ordered writes and whole-page canaries. The supplied adapter's stated numerical domain is signed 16-bit origins, unsigned 16-bit extents and unsigned 16-bit frame limits in its scalar registers. The centered adapter uses unsigned 16-bit centers and limits. Those contracts support SPEC_READY for both owners. The AF expansion retains DECOMPILED. Its ordinary tested domain has representable expanded records and frame-intersecting rectangles, and the other-angle continuation is untested. The fixtures use aligned private records and two separate input/output areas for the supplied adapter. No grade is assigned to the shared leaf helpers or report tags.

## Reproduction

Save both scripts in `PACKET`. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7 and corrected image-matched SQLite index. The second trailing revision is optional.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX" 14eada64 49d459e9
```

Both original extractions produce receipt SHA-256 `7cf8a31c4eb5cb992ee5238d823b5f22e779221c768baf281421c054262536ed`.

### verify.py

```python
"""Replay the stock fixed-size and supplied-rectangle clipping adapters."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into
import sys

import unicorn as uc
from unicorn import arm_const as arm

BASE, RECT, BOX, EXPAND = 0x635c6000, 0x63dac2c4, 0x63da5ac0, 0x63b0ce00
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
SRC, OUT, LIMIT, STACK, RET = (0x1d000000+4096*i for i in range(5))
SP=STACK+0x800
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
RANGES=((EXPAND,0x63b0ceb8),(RECT,0x63dac304),(BOX,0x63da5b16),(0x63b073e0,0x63b07400),
        (0x63dac202,0x63dac292),(0x63763b60,0x63763b6e),
        (0x63763b78,0x63763b90),(0x63763bc0,0x63763bd8),(0x63b0a17c,0x63b0a192))
POOLS=(0x63b07400,0x63b07404,0x63763b70,0x63763b74,0x63763b90,0x63763b94,
       0x63763bd8,0x63763bdc,0x645a72e8,0x645a4370)


def stock(path):
    image=Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def signed_half(value):
    return ((value + 32768) & 0xffff) - 32768


def axis_clip(origin, extent, limit):
    origin = signed_half(origin)
    if origin < 0:
        extent = (extent + origin) & 0xffff
        origin = 0
    if limit < origin + extent:
        extent = (limit - origin) & 0xffff
    return origin, extent


def clip(x,y,sx,sy,w,h):
    x,sx = axis_clip(x,sx,w)
    y,sy = axis_clip(y,sy,h)
    return x,y,sx,sy


def box_axis(center, limit):
    origin = max(0, signed_half(center - 10))
    if limit < origin + 20:
        origin = limit - 20
    return axis_clip(origin, 20, limit)


def case(image, entry, inputs, limits):
    w,h=limits
    out=bytearray(b"\xa5"*4096)
    src=bytearray(b"\x92"*4096)
    lim=bytearray(b"\xc7"*4096)
    if entry==RECT:
        x,y,sx,sy=inputs
        pack_into("<hhHH",src,4,x,y,sx,sy)
        result=clip(x,y,sx,sy,w,h)
        expected=[(OUT+4+2*i,2,v) for i,v in enumerate(result)]
        args=(SRC,w,h,OUT)
    elif entry==EXPAND:
        x,y,sx,sy,angle,fx,fy=inputs
        pack_into("<hhHH",out,4,x,y,sx,sy)
        pack_into("<HH",lim,0x10,w,h)
        pack_into("<HH",lim,0x1a2,fx,fy)
        mx,my=sx*fx//16,sy*fy//16
        expanded=((x-mx,y,sx+2*mx,sy+my),(x,y-mx,sx+my,sy+2*mx),
                  (x-my,y-mx,sx+my,sy+2*mx))[angle]
        result=clip(*expanded,w,h)
        expected=[(OUT+4+2*i,2,v) for i,v in enumerate(result)]
        args=(OUT,angle,LIMIT,0)
    else:
        cx,cy=inputs
        pack_into("<HH",src,4,cx,cy)
        pack_into("<HH",lim,4,w,h)
        x,sx=box_axis(cx,w)
        y,sy=box_axis(cy,h)
        result=(x,y,sx,sy)
        expected=[(OUT,4,0x644fa520)]+[(OUT+4+2*i,2,0) for i in range(4)]
        expected.extend((OUT+4+2*i,2,v) for i,v in enumerate(result))
        args=(OUT,SRC,LIMIT,0)
    assert min(result)>=0

    vm=uc.Uc(uc.UC_ARCH_ARM,uc.UC_MODE_THUMB)
    pages={page for lo,hi in RANGES for page in range(lo&~4095,(hi+4095)&~4095,4096)}
    for page in sorted(pages|{v&~4095 for v in POOLS}):
        vm.mem_map(page,4096,uc.UC_PROT_READ|uc.UC_PROT_EXEC)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for address,data,rights in ((OUT,out,3),(SRC,src,1),(LIMIT,lim,1),
                                (STACK,b"\xa5"*4096,3),(RET,b"\0"*4096,5)):
        vm.mem_map(address,4096,rights)
        vm.mem_write(address,bytes(data))
    for i,reg in enumerate(REG):
        vm.reg_write(reg,args[i] if i<4 else 0x77880000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)
    reads,writes=[],[]
    allowed={(va,4) for va in POOLS}|{(SRC+4+2*i,2) for i in range(4)}|{(LIMIT+4+2*i,2) for i in range(2)}
    if entry==EXPAND:
        allowed.update((OUT+4+2*i,2) for i in range(4))
        allowed.update((LIMIT+off,2) for off in (0x10,0x12,0x1a2,0x1a4))
    def code(_,pc,n,__):
        assert any(lo<=pc<pc+n<=hi for lo,hi in RANGES),hex(pc)
    def memory(_,kind,a,n,v,__):
        if SP-128<=a<a+n<=SP:
            return
        if kind==uc.UC_MEM_READ:
            assert (a,n) in allowed,(hex(a),n)
            reads.append((a,n))
        else:
            writes.append((a,n,v&((1<<(8*n))-1)))
            assert writes==expected[:len(writes)],(writes,expected)
    vm.hook_add(uc.UC_HOOK_CODE,code)
    vm.hook_add(uc.UC_HOOK_MEM_READ|uc.UC_HOOK_MEM_WRITE,memory)
    vm.emu_start(entry|1,RET,count=500)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==RET and vm.reg_read(arm.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(r) for r in REG[4:12]]==[0x77880000+i for i in range(4,12)]
    returned=vm.reg_read(REG[0])
    assert returned==(SP-36 if entry==RECT else OUT)
    assert writes==expected
    if entry==BOX:
        pack_into("<I",out,0,0x644fa520)
    pack_into("<4H",out,4,*result)
    assert vm.mem_read(OUT,4096)==out and vm.mem_read(SRC,4096)==src and vm.mem_read(LIMIT,4096)==lim
    assert vm.mem_read(SP,32)==b"\xa5"*32 and vm.mem_read(STACK,32)==b"\xa5"*32
    return [entry,inputs,limits,result,returned,reads,writes]


def verify(image):
    rows=[]
    for w,h in ((20,20),(32,49),(640,480)):
        for cx,cy in product((0,9,10,11,w-10,w-9,w-1),(0,9,10,11,h-10,h-9,h-1)):
            rows.append(case(image,BOX,(cx,cy),(w,h)))
        for x,y,sx,sy in product((-3,0,3,w-3),(-2,0,3,h-3),(3,7,13),(2,6,19)):
            rows.append(case(image,RECT,(x,y,sx,sy),(w,h)))
    for sample,limit,swap in product(
            ((-32768,0),(-32768,32767),(-32768,65535),(-12,3),(-12,12),(-12,13),
             (-1,0),(0,0),(0,65535),(30,0),(30,2),(32767,1),(32767,65535)),
            (0,1,19,20,32,32767,32768,65535),(False,True)):
        x,sx=sample
        args=(3,x,7,sx) if swap else (x,3,sx,7)
        dims=(43,limit) if swap else (limit,43)
        rows.append(case(image,RECT,args,dims))
    for center,limit,swap in product((0,1,9,10,11,22,500,32767,32768,32777,32778,65535),
                                      (0,1,7,19,20,21,32767,32768,65535),(False,True)):
        args=(8,center) if swap else (center,8)
        dims=(43,limit) if swap else (limit,43)
        rows.append(case(image,BOX,args,dims))
    for x,y,angle,fx,fy in product((0,7,38),(0,12,34),(0,1,2),(0,7,16),(0,5,12)):
        rows.append(case(image,EXPAND,(x,y,20,12,angle,fx,fy),(51,43)))
    return {"image_sha256":SHA,"af_expansion_returns":sum(row[0]==EXPAND for row in rows),"rectangle_returns":sum(row[0]==RECT for row in rows),
            "center_box_returns":sum(row[0]==BOX for row in rows),
            "ordered_output_writes":sum(len(row[-1]) for row in rows),
            "case_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),indent=2))
```

### membership.py

```python
"""Verify S9R clipping owner sizes, original calls and overlap."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, BOX, EXPAND, RECT, SHA, stock

OWNERS={RECT:(74,((0x63b0ceaa,EXPAND),(0x63da3230,0x63da3106))),
        BOX:(104,((0x63da5c40,0x63da5b6c),)),
        EXPAND:(204,((0x63da5008,0x63da4ea0),))}
LABEL=0x63f707bb


def check(data,index,refs):
    cs=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    def op(site,size):
        instruction,=cs.disasm(data[site-BASE:site-BASE+size],site)
        return instruction.mnemonic,instruction.op_str

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        sig=avcam_shards._signals(db)
        assert sig["meta"]["image_sha256"]==SHA and len(sig["functions"])==58144
        dom=avcam_shards._propagate(avcam_shards._own_domains(sig),sig)
        for va,(size,edges) in OWNERS.items():
            assert dom.get(va,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",
                              (va,)).fetchall()==[(site,parent,"bl") for site,parent in edges]
            for site,_ in edges:
                assert op(site,4)==("bl",f"#{va:#x}")
        assert db.execute("SELECT site_va FROM string_ref WHERE function_va=? AND string_va=?",
                          (EXPAND,LABEL)).fetchall()==[(0x63b0ce94,)]
        for leaf in (0x63dac202,0x63dac244):
            assert not db.execute("SELECT 1 FROM function WHERE va=?",(leaf,)).fetchone()
    for site,idx in ((0x63dac2de,0x63dac244),(0x63da5afe,0x63dac244),(0x63da5af4,0x63dac202)):
        assert op(site,4)==("bl",f"#{idx:#x}")
    assert op(0x63b0ce8e,2)==("ldr","r2, [pc, #0x38]")
    assert op(0x63b0ce94,2)==("add","r2, pc")
    assert (unpack_from("<I",data,0x63b0cec8-BASE)[0]+0x63b0ce98)&0xffffffff==LABEL
    name=b"ExpandJudgeAfareaOverlapArea angle:%d\0"
    assert data[LABEL-BASE:LABEL-BASE+len(name)]==name
    for ref in refs:
        for ledger in ("leaf-functions","setting-functions"):
            rows=subprocess.check_output(["git","show",f"{ref}:docs/avcam-map/{ledger}.jsonl"],text=True)
            for row in map(json.loads,rows.splitlines()):
                va=row["va"]
                assert (int(va,16) if isinstance(va,str) else va) not in OWNERS
        found=subprocess.run(["git","grep","-ilE","63dac2c4|63da5ac0|63b0ce00",ref,"--","docs"],
                             text=True,capture_output=True)
        assert found.returncode==1 and not found.stdout,(ref,found.stdout,found.stderr)
    return {"image_sha256":SHA,"domain":"9R","function_denominator":58144,
            "owners":{hex(va):{"size":size,"incoming":[[hex(site),hex(c)] for site,c in edges]}
                      for va,(size,edges) in OWNERS.items()},"uncredited_refs":refs}


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["14eada64"]),indent=2))
```
