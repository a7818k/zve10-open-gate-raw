# E2566 — Scale selection and five-field shading coefficient publication

Two exact Shard 9R photographic routines support **DECOMPILED → SPEC_READY** for the measured ordinary numerical contracts. The proposed delta is `(0 unmapped, 0 located, -2 decompiled, +2 spec_ready)` on both `3f861ca7` and `ce54bbd2`.

| Fixed and native entry | Indexed bytes | Existing grade | Stock caller BLs exercised |
| --- | ---: | --- | --- |
| `0x6398b4bc` | 224 | DECOMPILED, `linked-decompiled-functions-3.jsonl:884` | `0x6398b5aa`, `0x6398c472` |
| `0x6398a2bc`, ShapeQsrfShd | 372 | DECOMPILED, [E2301](2301-avcam-yc-shading-shape-color-lanes.md) booked by `cd7733cc` | `0x6398b608`, `0x6398b62c`, `0x6398b662`, `0x6398b686`, `0x6398b752`, `0x6398b77a`, `0x6398c50a`, `0x6398c532` |

Both keys are the original Thumb entries. The verifier checks the entire corrected index identity, both rows and their exact incoming stock BL sets. The separate historical audit searched each pin's automatic ledgers by key, native entry, Thumb alias, exact span hash and the scale producer's native-body digest. It also checked manual references. [E2220](2220-avcam-four-channel-calibration-coefficient-interpolation.md) cites ShapeQsrfShd as an exclusive range end. E2301 owns the manual grade. The scale producer's automatic row is the only prior grade for that key. The enclosing callers, bracket and typed readers receive zero additional credit.

## Scale halfword producer

The native callers `0x6398b5a0` and `0x6398c468` invoke the producer and later read the resulting halfword at object +0x6a into r7 and r6 respectively. Those registers supply the scale argument at the later ShapeQsrfShd calls. The two exact scope windows for the producer start at the encloser's initial argument and frame moves, execute its original BL, and check its first post-return argument moves with the original enclosing frame still live. The downstream shape fixtures stage the scale value in the same live register. The replay does not join the intervening owner population paths.

The producer reads the full request mode word at +0x80. Mode zero selects default 255 unless calibration byte +0x1fd is exactly one. With that enable, calibration byte +0x200 equal to one selects the two-knot path. Its first knot is the low halfword of request +0xa0 plus calibration +0x204, the second is calibration +0x202, and the query is request +0x9e. Its unsigned ordinates are the stock halfwords 0 and 255 at `0x63e63152`. The other enabled mode-zero route selects the shared four-knot axis at bank +0x88, with the ordinates from calibration +0x1f3. Mode one selects default 255 unless calibration +0x1fe equals one. The enabled route reads the shared four-knot axis at +0x32, request query +0xa2 and the distinct byte row at calibration +0x1f7.

The independent oracle uses the binary-search/bracket and narrower bias formulas from the prior [E2558](2558-avcam-chroma-noise-reduction-coefficient-production-to-native-return.md) numerical model. The selected value times the calibration byte at +0x1c7 is divided by 255, and the result is stored as one halfword at object +0x6a. The direct original return retains that value in r0. Fixtures cover both knot directions, all-equal knots, endpoints, a wrapping constructed two-knot coordinate and gain zero through 255. Only mode words 0 and 1 belong to the tested ordinary domain. Other values enter a separate diagnostic path.

## ShapeQsrfShd

E2301 established the direct function and its independent Q8 grid oracle. The new verifier reuses that oracle and ties it to all eight original call sites. Three calls from `0x6398b5a0` and one from `0x6398c468` supply color zero. The first uses r10 from earlier in the enclosing function, where an original compare gates it to zero. The remaining four calls supply color three. Direct fixtures additionally cover the supported local color words 1 and 2, which select zero base coefficients.

Colors 0 and 3 obtain the original four signed interpolated numbers in orders `29,28,31,30` and `33,32,35,34`. The frame stages both supported grid depths and rounding modes. Selected calibration policy 1 clears two lanes. The enabled per-color replacement overwrites all five signed halfword inputs from the calibration table. The first four output **words** are those signed values multiplied by the requested scale and divided by 255 toward zero. The fifth is sign-extended and unscaled. The observer checks actual original interpolation calls and corner indices, divided numerators, the five ordered word stores, local register return and native continuation. Controls check the entire result records and surrounding private stack and output canaries with no observation hooks. Color words beyond 0–3 remain outside scope because they select the separate diagnostic path.

Per extract, 3,072 direct shape returns and 768 returns at each of its eight original call sites combine with 864 direct and 1,728 original caller returns for the scale producer. Both profiles yield 11,808 numerical returns, with each traced case repeated on a fresh hook-free emulator. The observed union covers 102 ordinary shape instructions and 74 ordinary scale-owner instructions. The numerical receipt covers the image, corrected index, original call sites and both routines. Prior-grade ownership was checked separately in the two Git trees.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in shading_scale; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `shading_scale.py` | `d6af75af16aa459ae7670b6ef5714d45e38406a9bccfa92dd00dcf0964cede15` |

## shading_scale.py

```python
"""Verify two linked YC shading arithmetic records and their stock callers."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3,sys
from struct import unpack_from
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import verify_index
from scale_model import run,ENTRY,WINDOWS,LOCAL
from shape_model import verify,stock,HOST,BASE,CODE

SHAPE_CALLS={0x6398b5a0:(0x6398b608,0x6398b62c,0x6398b662,0x6398b686,0x6398b752,0x6398b77a),
             0x6398c468:(0x6398c50a,0x6398c532)}
SCALE_CALLS={0x6398b5a0:(0x6398b5aa,),0x6398c468:(0x6398c472,)}
def main():
    image=stock(sys.argv[1])
    logical=verify_index(sys.argv[2])
    db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    word=lambda address: unpack_from("<I",image,address-BASE)[0]
    assert word(0x6398b58c)+0x6398b4cc==0x645a21e4
    assert 0x645a21e4+word(0x6398b590)==0x645a99a8 and word(0x645a99a8)==0x64335c58
    assert 0x645a21e4+word(0x6398b598)==0x645aa864 and word(0x645aa864)==0x64332340
    assert word(0x6398b594)+0x6398b51a==0x63e63152
    assert word(0x63e63152)==0x00ff0000
    for pc,operands in ((0x6398b5ca,"r7, [r4, #0x6a]"),(0x6398c492,"r6, [r4, #0x6a]")):
        op=next(md.disasm(image[pc-BASE:pc-BASE+4],pc))
        assert op.mnemonic=="ldrh.w" and op.op_str==operands
    assert sha256(image[ENTRY-BASE:0x6398b58c-BASE]).hexdigest()=="7f05ae2ad09f0e84348d70a27c32f6615a2c85bc20249aa4dfac88efe39c0bde"
    rows={}
    for entry,size,caller_map,runner,local in ((HOST,372,SHAPE_CALLS,verify,CODE[:5]),(ENTRY,224,SCALE_CALLS,run,LOCAL)):
        span=entry+size
        expected_sites={site:caller for caller,sites in caller_map.items() for site in sites}
        assert db.execute("select va,size,region from function where va in (?,?,?)",(entry-1,entry,entry+1)).fetchall()==[(entry,size,"code")]
        assert dict(db.execute("select site_va,caller_va from call_edge where callee_va=? and kind='bl'",(entry,)))==expected_sites
        for site in expected_sites:
            call=next(md.disasm(image[site-BASE:site-BASE+4],site))
            assert (call.mnemonic,call.op_str)==("bl",f"#{entry:#x}")
        expected={i.address for lo,hi in local for i in md.disasm(image[lo-BASE:hi-BASE],lo)}
        runs={}
        union=set()
        for site in (None,*sorted(expected_sites)):
            a,pcs=runner(image,site,True)
            b,empty=runner(image,site,False)
            assert a==b and not empty
            union.update(pcs)
            runs[hex(site) if site else "direct"]={"traced":a,"hook_free":b,"owner_starts":len(pcs)}
        assert union==expected,(hex(entry),[hex(x) for x in sorted(expected-union)])
        rows[hex(entry)]={"indexed_bytes":size,"runs":runs,"ordinary_owner_starts":len(union)}
    print(json.dumps({"logical_index":logical,"verified":rows},indent=2,sort_keys=True))
if __name__=="__main__":
    main()
```

## interpolation.py

```python
"""Independent signed-biased table interpolation for the optical scale replay."""
from bisect import bisect_left, bisect_right

def bracket(axis,key):
    ascending=axis[0]<=axis[-1]
    index=bisect_right(axis,key) if ascending else bisect_left([-k for k in axis],-key)
    if index in (0,len(axis)):
        return 0,index,1,1
    lo,hi=sorted(axis[index-1:index+1])
    return (1 if ascending else 2),index,key-lo,hi-lo


def predict(values,selection,width):
    mode,index,distance,span=selection
    if mode==0:
        value=values[-1 if index else 0]
    else:
        a,b=values[index-1:index+1]
        if mode==2:
            a,b=b,a
        delta=b-a
        numerator=delta*distance+(span//2 if delta>=0 else -(span//2))
        if width<4:
            numerator=(numerator+2**31)%2**32-2**31
        value=a+((-1 if numerator<0 else 1)*(abs(numerator)//span))
    return value%2**(8*width)
```

## shape_model.py

```python
"""Verify the stock ShapeQsrfShd calculation with original calibration interpolation."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
HOST,MIX,CELL,DIV=0x6398a2bc,0x6398970c,0x63983914,0x635d9da0
CAL,OVERRIDE=0x64335c58,0x6441d848
SRC,GRID,MAP1,MAP2,BANK=(0x22400000+4096*i for i in range(5))
STACK,OUT,RET=(0x22500000+4096*i for i in range(3))
SP=STACK+0x800
R=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
MASK=0xffffffff
CODE=((HOST,0x6398a2d4),(0x6398a2d8,0x6398a324),(0x6398a32e,0x6398a35e),
      (0x6398a362,0x6398a3ba),(0x6398a3d0,0x6398a404),
      (MIX,0x63989ba2),(CELL,0x6398392e),(0x639839a2,0x63984334),
      (0x63984340,0x63984366),(0x63984374,0x6398443c),(0x63d44aa4,0x63d44ae2),
      (DIV,0x635da022))
RO=((0x645a9000,0x645aa000),(0x645ac000,0x645ad000))
SEQ=((29,28,31,30),(),(),(33,32,35,34))


def stock(path):
    raw=Path(path).read_bytes()
    assert __debug__ and len(raw)==16_674_456 and sha256(raw).hexdigest()==SHA
    assert raw[0x6398a2d4-BASE:0x6398a2d8-BASE]==bytes((2,45,45,20))
    assert raw[0x6398a35e-BASE:0x6398a362-BASE]==bytes((2,13,24,35))
    for slot,pointer in ((0x645a99a8,CAL),(0x645acd50,OVERRIDE)):
        assert raw[slot-BASE:slot-BASE+4]==pack("<I",pointer)
    return raw


def trunc(n,d):
    return n//d if n>=0 else -((-n)//d)


def blend(a,b,f,rounded):
    n=(b-a)*f
    return a+trunc(n+(128 if n>=0 else -128)*rounded,256)


def bank_value(selector,i):
    return ((i*i*23+i*113+selector*107)%561)-280


def bank_index(selector):
    return selector-27 if selector<32 else selector-16


def oracle(selector,dims,at,fractions,rounded,depth,absent):
    read_corners=[]

    def value(dx,dy,dz,dw):
        i,j,k,m=(coord+(inc if dim>1 else 0)
                 for coord,dim,inc in zip(at,dims,(dx,dy,dz,dw),strict=True))
        flat=((i*dims[1]+j)*dims[3]+m) if selector>=30 else (
             ((i*dims[1]+j)*dims[2]+k)*dims[3]+m)
        read_corners.append((i,j,k,m))
        return 0 if absent else bank_value(selector,flat)

    def plane(z):
        corner={(x,y,w):value(x,y,z,w) for x,y,w in product(range(2),repeat=3)}
        x={(y,w):blend(corner[0,y,w],corner[1,y,w],fractions[0],rounded)
           for y,w in product(range(2),repeat=2)}
        y=[blend(x[j,0],x[j,1],fractions[3],rounded) for j in range(2)]
        return blend(*y,fractions[1],rounded)

    first=plane(0)
    if depth:
        first=blend(first,plane(1),fractions[2],rounded)
    return first,read_corners


def verify(image,site=None,traced=True):
    # The first parent uses R7 for the scale. The second uses R6.
    contexts = {0x6398b608:(0,"r8","r7"),0x6398b62c:(3,"r8","r7"),
                0x6398b662:(0,"stack12","r7"),0x6398b686:(3,"stack12","r7"),
                0x6398b752:(0,"stack12","r7"),0x6398b77a:(3,"stack12","r7"),
                0x6398c50a:(0,"stack0","r6"),0x6398c532:(3,"stack0","r6")}
    context=contexts.get(site)
    start,stop=(site-8,site+4) if site else (HOST,RET)
    code=CODE+(((start,stop),) if site else ())
    local=set()
    entered=[]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code_pages={p for a,b in code for p in range(a&~4095,((b-1)&~4095)+4096,4096)}
    for p in code_pages|{a for a,_ in RO}:
        vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in code_pages else 0))
        vm.mem_write(p,image[p-BASE:p-BASE+4096])
    for p in (SRC,GRID,MAP1,MAP2,CAL&~4095,OVERRIDE&~4095):
        vm.mem_map(p,4096,u.UC_PROT_READ)
    vm.mem_map(BANK,4*4096,u.UC_PROT_READ)
    stack,out,ret,sp=STACK,OUT,RET,SP
    if context and context[1].startswith("stack"):
        out=sp+int(context[1][5:])
    vm.mem_map(stack,4096)
    vm.mem_map(OUT,4096)
    vm.mem_map(ret,4096,u.UC_PROT_EXEC)
    calls,reads,stores,divs=[],[],[],[]
    digest=sha256()

    def step(cpu,pc,size,_):
        assert any(a<=pc<pc+size<=b for a,b in code),hex(pc)
        if HOST<=pc<0x6398a404:
            local.add(pc)
        if pc==HOST:
            entered.append(tuple(cpu.reg_read(r) for r in R[:4]))
            assert cpu.reg_read(arm.UC_ARM_REG_LR)==(site+5 if site else RET|1)
        if pc==MIX:
            assert cpu.reg_read(R[0])==SRC
            calls.append(cpu.reg_read(R[1]))
        elif pc==CELL:
            f=cpu.reg_read(arm.UC_ARM_REG_SP)
            aux=cpu.mem_read(f,8)
            reads.append((cpu.reg_read(R[1]),cpu.reg_read(R[2]),cpu.reg_read(R[3]),
                          int.from_bytes(aux[:4],"little"),int.from_bytes(aux[4:],"little")))
        elif pc==DIV:
            divs.append((cpu.reg_read(R[0]),cpu.reg_read(R[1])))

    def access(_,kind,a,n,value,__):
        if sp-0x200<=a<a+n<=sp:
            return
        if kind==u.UC_MEM_WRITE:
            assert out<=a<a+n<=out+20,(hex(a),n)
            stores.append((a-out,n,value&MASK))
            return
        assert any(lo<=a<a+n<=hi for lo,hi in (
            (HOST,0x6398a414),(0x63989ba4,0x63989bac),(CELL,0x6398443c),(SRC,SRC+0x134),(GRID,GRID+0x14),
            (MAP2,MAP2+20*4),(BANK,BANK+4*4096),(CAL+0x1d4,CAL+0x1d5),
            (CAL+0x26a,CAL+0x26b),(OVERRIDE+0x110,OVERRIDE+0x141),*RO)),(hex(a),n)

    if traced:
        vm.hook_add(u.UC_HOOK_CODE,step)
        vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    n=0
    for color,shape,frac,rounded,depth,policy,override,scale,masked in product(
        (context[0],) if context else range(4),(((2,2,2,2),(0,0,0,0)),((1,2,1,2),(0,0,0,0))),
        ((128,91,209,17),(0,256,128,256)),(False,True),(0,1),(0,1,2),(0,1),(0,1,113,255),(0,1)):
        dims,at=shape
        grid=bytearray(4096)
        grid[:4]=bytes(dims)
        pack_into("<2I",grid,0xc,MAP1,MAP2)
        source=bytearray(4096)
        source[0x10c]=depth
        pack_into("<I",source,0x130,GRID)
        for i,(coord,fraction) in enumerate(zip(at,frac,strict=True)):
            source[0x8e+4*i]=coord
            pack_into("<H",source,0x90+4*i,fraction)
        pointers=bytearray(4096)
        expected_reads=[]
        expected=[]
        for j,selector in enumerate(SEQ[color]):
            absent=masked and j==1
            addr=BANK+j*4096
            pack_into("<I",pointers,4*bank_index(selector),0 if absent else addr)
            vm.mem_write(addr,pack("<16h",*(bank_value(selector,i) for i in range(16))))
            value,coords=oracle(selector,dims,at,frac,rounded,depth,absent)
            expected_reads.extend((selector,*xy) for xy in coords)
            expected.append(value)
        wanted=([0]*4 if not expected else expected)+[0]
        if policy==1:
            wanted[1]=wanted[3]=0
        overrides=[-301-color,99+color,-17-color,217+color,7+color]
        if override:
            wanted=overrides
        result=[trunc(x*scale,255)&MASK for x in wanted[:4]]+[wanted[4]&MASK]
        vm.mem_write(SRC,bytes(source))
        vm.mem_write(GRID,bytes(grid))
        vm.mem_write(MAP1,bytes(4096))
        vm.mem_write(MAP2,bytes(pointers))
        vm.mem_write(CAL+0x1d4,bytes((policy,)))
        vm.mem_write(CAL+0x26a,bytes((rounded,)))
        vm.mem_write(OVERRIDE+0x140,bytes((override,)))
        vm.mem_write(OVERRIDE+0x110+10*color,pack("<5h",*overrides))
        vm.mem_write(stack,b"\x9b"*4096)
        vm.mem_write(OUT,b"\xa3"*4096)
        seeds=[out,SRC,scale,color]+[0x6c850000+i for i in range(4,13)]
        if context:
            seeds[5]=SRC
            seeds[int(context[2][1:])]=scale
            if context[1]=="r8":
                seeds[8]=out
            if site==0x6398b608:
                seeds[10]=0
        for r,v in zip(R,seeds,strict=True):
            vm.reg_write(r,v)
        vm.reg_write(arm.UC_ARM_REG_SP,sp)
        vm.reg_write(arm.UC_ARM_REG_LR,ret|1)
        entered.clear()
        calls.clear()
        reads.clear()
        stores.clear()
        divs.clear()
        vm.emu_start(start|1,stop,count=11000)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==sp
        assert [vm.reg_read(r) for r in R[4:12]]==seeds[4:12]
        assert vm.reg_read(R[0])==result[0]
        if traced:
            assert entered==[(out,SRC,scale,color)]
            assert calls==list(SEQ[color]) and reads==expected_reads
            assert divs==[(wanted[j]*scale&MASK,255) for j in (3,2,1,0)]
            assert stores==[(4*j,4,result[j]) for j in (3,2,1,4,0)]
        if out==OUT:
            assert bytes(vm.mem_read(out,4096))==pack("<5I",*result)+b"\xa3"*4076
            assert vm.mem_read(sp,0x800)==b"\x9b"*0x800
        else:
            offset=out-sp
            expected=b"\x9b"*offset+pack("<5I",*result)+b"\x9b"*(0x800-20-offset)
            assert vm.mem_read(sp,0x800)==expected
        assert vm.mem_read(stack,0x600)==b"\x9b"*0x600
        digest.update(repr((color,shape,frac,rounded,depth,policy,override,scale,masked,result)).encode())
        n+=1
    return dict(image=SHA,returns=n,result_sha256=digest.hexdigest()),sorted(local)


if __name__=="__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

## scale_model.py

```python
"""Verify the optical scale producer that feeds ShapeQsrfShd."""
from collections import Counter
from hashlib import sha256
from itertools import product
from struct import pack,pack_into
import unicorn as u
from unicorn import arm_const as arm
from interpolation import bracket,predict

BASE=0x635c6000
ENTRY=0x6398b4bc
CAL,KNOTS=0x64335c58,0x64332340
STACK,DEST,SRC,RET=(0x22900000+i*4096 for i in range(4))
SP=STACK+0x800
PAD=b"\xad"*4096
REG=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
WINDOWS={0x6398b5aa:(0x6398b5a4,0x6398b5b2,0x38),0x6398c472:(0x6398c46c,0x6398c47a,0x20)}
LOCAL=((ENTRY,0x6398b56c),(0x6398b576,0x6398b58c))
U8,U16,BRACKET,DIV=0x639488e8,0x63948988,0x63d40d20,0x635d9da0
HELPERS=((0x63d40d10,0x63d40daa),(U8,0x639488fa),(0x639488fc,0x6394896e),
         (0x6394897a,0x63948980),(U16,0x6394899a),(0x6394899c,0x63948a12),
         (0x63948a1e,0x63948a24),(DIV,0x635da022))

def run(image,site,traced):
    begin,end,frame=WINDOWS[site] if site else (ENTRY,RET,0)
    ranges=LOCAL+HELPERS+(((begin,end),) if site else ())
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={pc&-4096 for lo,hi in ranges for pc in range(lo,hi,2)}
    for page in pages|{0x645a9000,0x645aa000,0x63e63000}:
        cpu.mem_map(page,4096,5 if page in pages else 1)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (CAL&-4096,KNOTS&-4096,SRC,STACK,DEST,RET):
        cpu.mem_map(page,4096,5 if page==RET else 3 if page in (STACK,DEST) else 1)
    if traced:
        def code(vm,pc,width,_):
            if not any(lo<=pc<pc+width<=hi for lo,hi in ranges):
                raise RuntimeError(f"Outside ordinary body at {pc:#x}")
            if ENTRY<=pc<0x6398b58c:
                seen.add(pc)
            if pc==ENTRY:
                assert tuple(vm.reg_read(reg) for reg in REG[:2])==(DEST,SRC)
                assert vm.reg_read(arm.UC_ARM_REG_LR)==(site+5 if site else RET|1)
            if pc in (U8,U16,BRACKET,DIV):
                calls.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        def write(vm,kind,addr,size,value,_):
            if STACK<=addr<addr+size<=SP-frame:
                return
            assert addr==DEST+0x6a and size==2
            stores.append(value&65535)
        cpu.hook_add(u.UC_HOOK_CODE,code)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE,write)
    seen=set()
    calls=[]
    stores=[]
    counts=Counter()
    digest=sha256()
    for mode,enable0,enable1,pairflag,order,key,gain in product(range(2),(0,1),(0,1),(0,1),range(3),(0,50,100,150,300,65535),(0,73,255)):
        src=bytearray(4096)
        pack_into("<I",src,0x80,mode)
        pack_into("<3H",src,0x9e,key,50,key)
        cal=bytearray(0x210)
        cal[0x1c7]=gain
        cal[0x1fd:0x201]=bytes((enable0,enable1,0,pairflag))
        row=(2,251,90,177) if order!=1 else (177,90,251,2)
        cal[0x1f3:0x1f7]=bytes(row)
        cal[0x1f7:0x1fb]=bytes(row[::-1])
        axis=(0,100,200,300) if order==0 else (300,200,100,0) if order==1 else (100,100,100,100)
        pack_into("<2H",cal,0x202,axis[-1],axis[0]-50&65535)
        pair=((axis[0]-50&65535)+50&65535,axis[-1])
        cpu.mem_write(CAL,bytes(cal))
        cpu.mem_write(KNOTS+0x88,pack("<4H",*axis))
        cpu.mem_write(KNOTS+0x32,pack("<4H",*axis))
        cpu.mem_write(SRC,bytes(src))
        cpu.mem_write(STACK,PAD)
        cpu.mem_write(DEST,PAD)
        seeds=[DEST,SRC,0,0]+[0x12340000+i for i in range(4,13)]
        for reg,val in zip(REG,seeds,strict=True):
            cpu.reg_write(reg,val)
        cpu.reg_write(arm.UC_ARM_REG_SP,SP)
        cpu.reg_write(arm.UC_ARM_REG_LR,RET|1)
        cpu.reg_write(arm.UC_ARM_REG_CPSR,0x33)
        calls.clear(); stores.clear()
        if mode==0 and enable0 and pairflag:
            label="two_knot"
            coefficient=predict((0,255),bracket(pair,key),2)
            typed=(U16,0x63e63152)
        elif mode==0 and enable0:
            label="four_knot_0"
            coefficient=predict(row,bracket(axis,key),1)
            typed=(U8,CAL+0x1f3)
        elif mode==1 and enable1:
            label="four_knot_1"
            coefficient=predict(row[::-1],bracket(axis,key),1)
            typed=(U8,CAL+0x1f7)
        else:
            label="default"
            coefficient=255
            typed=None
        expect=coefficient*gain//255
        cpu.emu_start(begin|1,end,count=2000)
        if cpu.reg_read(arm.UC_ARM_REG_PC)!=end or cpu.reg_read(arm.UC_ARM_REG_SP)!=SP-frame:
            raise RuntimeError("Unexpected caller return or stack boundary")
        if traced:
            assert stores==[expect]
            filtered=[(pc,b) for pc,a,b in calls if pc in (U8,U16)]
            assert filtered==([] if typed is None else [typed]),(label,filtered,typed)
        assert tuple(cpu.reg_read(reg) for reg in REG[:2])==(DEST,SRC) if site else cpu.reg_read(REG[0])==expect
        assert bytes(cpu.mem_read(DEST,4096))==PAD[:0x6a]+pack("<H",expect)+PAD[0x6c:]
        assert bytes(cpu.mem_read(SRC,4096))==src
        expected_saved=seeds[4:12]
        if site: expected_saved[:2]=[DEST,SRC]
        assert [cpu.reg_read(reg) for reg in REG[4:12]]==expected_saved
        digest.update(repr((mode,enable0,enable1,pairflag,order,key,gain,expect)).encode())
        counts[label]+=1
    return {"counts":counts,"sha256":digest.hexdigest()},sorted(seen)
```
