# E2580 — Stock Oneshot face-list population and the 390-byte EXIF records

The stock ILCE-6400 v2.00 Oneshot producer writes the face frame into an actual `Camera::FC::DataOneshot::FaceData` pool member and links that member to the list the EXIF writer uses at context `+0x21c`. Both corresponding EXIF wrappers return normally with populated type-zero private photographic records. Both independently extracted images have identical receipts. This closes the missing producer and concrete virtual call for one list family.

## Producer and virtual dispatch

The native constructor slice at `0x63da8082` initializes the circular sentinel at context `+0x21c` and passes the node pool at `+0xb4`. Its native face pool at `+0x22c` constructs eight 0x70-byte members via `0x63da7e16 → 0x63b0ef74`. The latter calls the original FaceBase constructor and installs address point `0x645025a0`. The packaged RTTI name identifies DataOneshot::FaceData. The stock slot at address point `+0x18` contains `0x63d9c317`.

The indexed parent `0x63b246a8` calls `0x63da6456` at `0x63b246fa`. Its original body allocates one unused member from the pool at `0x63da6476`, initializes its numerical sequence ID and zero kind/marker at `0x63da647e`, and copies the upstream face frame at `0x63da6490`. That copy calls the upstream item's native virtual getter and the destination's native setter at slot `+0xc`. The ordinary prior-face pool takes 20 native FaceBase objects at context `+0x5d0` with stride 0x1c. The tested producer uses those native objects with staged positive frame halfwords, grouping bytes and score. The earlier prior-list iteration, detector, and history decisions are outside the executed slice.

Insertion is requested at `0x63da64b0` for context `+0x21c`. The replay divides that path around external lock calls at `0x63da63b0` and `0x63da63c4`. The original node allocator setup and the original local free-node pop `[0x63da63b4,0x63da63c2)` run. The same allocated node then enters the original link path `[0x63da6416,0x63da6430)`, with the list-end argument and address of the already allocated face member staged at the original call boundary. The original code writes the payload, both links and count. There is no host-written output list link or face vptr and no substituted lock return. The replay does not claim a continuous producer call through the external locking operations.

The native writer at `0x63d9ef0a` follows the resulting real links, reads each derived vptr, calls slot `+0x18` at `0x63d9efb8`, and receives the embedded frame address at item `+0x10`. The original reader converts frame halfwords `a,b,c,d` to `B,A,C,C`, rounded on the corresponding width or height. The oracle uses asymmetric frame fields and checks the repeated C coordinate in every slot. With native type zero, the next two coordinate groups are all ones and the score is 255. The independent model checks these fields, the group and marker byte lane, count, all 390 destination bytes and the surrounding canary.

## Caller coverage and remaining boundary

Each extraction and profile produces 54 complete native returns. There are 18 direct enabled writer calls and 18 calls each through `0x63b09210` and `0x63b09280`. The cases cross three dimension pairs, three frames and one or two original linked items. The wrapper trials begin with private date, dimensions and score and compare the entire original 94-byte prefix and trailer, then verify the wrapper returns 390 with SP and saved registers restored. The normal masked logger runs without reporter substitution. Fresh hook-free runs reproduce the same results. The receipt digest is `ee825d653246b83e4bf3fed146daba7ea0ed612d1000145edbac9b8c049a34bc`.

The context-`+0xa8` writer remains open for populated original records. A concrete pool witness exists in the DataDummy path. The original `0x63da8210` initializer creates the sentinel at `+0xa8` and the offset-`+0xb8` pool of eight 0x50-byte objects via `0x63da7ef6 → 0x63b0efd8`. Their stock RTTI is DataDummy::FaceData at address point `0x645025d8`, with the same original getter. In the exact `0x63b0f858` parent of FeatureCaptureDummy, three PC-relative pointers resolve the same global context `0x643b85ac`. It initializes the context, clears that list through `0x63da817e`, and passes the context to `0x63daa628` without a subsequent insertion. That particular original wrapper route is an empty-list witness. The other original `+0xa8` wrapper reaches `0x63d9f3e8` from the FeaturePanoramaFaceMeta table slot `0x645029d8`, via `0x63dabc44`, with an incoming context whose populated producer is still unidentified. No synthetic population is attributed to either `+0xa8` caller.

At upstream `3f861ca7` and topic `1bc4978c`, the two writers and four wrappers retain their [E2449](2449-avcam-populated-exif-trailer-records.md)/[E2451](2451-avcam-populated-exif-wrapper-geometry-handoff.md) DECOMPILED records. E2271 originally booked the Oneshot writer at `0x63d9ef0a` as DECOMPILED, and E1868 booked the two wrappers at `0x63b09210` and `0x63b09280`. These same grades are present on `04ab1fd6`. The native getter `0x63d9c316` owns no exact fixed row. The two concrete pool constructors and the insertion helper are already SPEC_READY. The larger producer `0x63da6456` retains [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) DECOMPILED because its full prior-list and lock path remains open. E2580 adds no grade or tag credit. Populated type-two metadata for the attributed list remains separate.

## Full list capacity at the original wrapper callers

Each stock extraction also returned all 390 expected bytes across 324 observed cases and 324 hook-free controls. The original callers prepare their arguments and return to `0x63b1a1fa` and `0x63daa680`. This corpus includes the direct writer, three starting frames, all nine populations from empty to eight, and four source dimension cases. A zero width defaults to 320 and a zero height defaults to 240. The zero-dimension cases exercise each default separately and both together. The input frame fields increase by three per slot, making an interchange between slots visible in the output.

The corpus alternates upstream group markers 1 and 2 independently of population. The stock encoder uses distinct handling for marker values 0–2 and a fallback for other values. An early attempt to use the slot ordinal as the marker predicted two incorrect bytes for the third slot. The final model validates markers 1 and 2 across the full list and scopes the coordinate and flag claims accordingly. The two wrappers and their shared writer retain their prior grades under this type-zero evidence.

The combined three-type result and the subsequent grades for these Oneshot owners are recorded in [E2584](2584-avcam-oneshot-exif-three-record-types-and-wrapper-returns.md).

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exif_oneshot exif_oneshot_capacity; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exif_oneshot.py` | `ee825d653246b83e4bf3fed146daba7ea0ed612d1000145edbac9b8c049a34bc` |
| `exif_oneshot_capacity.py` | `507c1724f47aa4d19ba27405d57f01de41eb8238721f1f5a619e2572416c36b0` |

## exif_oneshot.py

```python
"""Replay populated Oneshot EXIF metadata from its stock pool and wrapper entries."""
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into,unpack
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
from prefix_fences import PREFIX_CODE,IMAGE_READS

BASE=0x635c6000
CTX=0x23000000
STK=CTX+0x1000
OUT=CTX+0x2000
SP=STK+0xe00
SRC=CTX+0x3000
FORM_BSS,FORM_DATA=0x643aa000,0x6455e000
MASK,SEQUENCE=0x643b64d8,0x643b78e4
WRAPPERS={0x63b09210:(0xe,0xa,0x18),0x63b09280:(0xc,8,0x2c)}

STOP=0x14000000
LIST=CTX+0x21c
POOL=CTX+0x22c
UPSTREAM=CTX+0x5d0
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
PC=a.UC_ARM_REG_PC
CALLERS = {
    0x63b09210: (0x63b1a1ec, 0x63b1a1f6, 0x63b1a1fa),
    0x63b09280: (0x63daa678, 0x63daa67c, 0x63daa680),
}
CODE = tuple((start, return_pc) for start, _, return_pc in CALLERS.values()) + ((0x63da8008,0x63da801a),(0x63da7fce,0x63da8008),(0x63da8082,0x63da809c),
      (0x63da7f52,0x63da7f6a),(0x63da7e16,0x63da7e52),(0x63b0ef74,0x63b0ef8c),
      (0x63b0520c,0x63b05250),(0x63763b48,0x63763ba8),(0x63da7e7a,0x63da7ea4),
      (0x63da6472,0x63da6482),(0x63b0dc9c,0x63b0dcc4),(0x63da5f44,0x63da5f90),(0x63da648c,0x63da6494),
      (0x63d9c316,0x63d9c31a),(0x63d9c3de,0x63d9c3e4),(0x63cd3bae,0x63cd3bd2),
      (0x63da64aa,0x63da64b4),(0x63da63aa,0x63da6456),(0x63d9d6ea,0x63d9d714),
      (0x63d9cd7a,0x63d9cd7e),(0x63d9eeec,0x63d9eef0),
      (0x63d9ef0a,0x63d9ef80),(0x63d9ef80,0x63d9f028),
      (0x63d9f028,0x63d9f3a6),(0x63d9cd4e,0x63d9cd9c),(0x63d9eef0,0x63d9ef0a),
      (0x63ab877c,0x63ab88a0),(0x63b05890,0x63b058ba),(0x63cd1650,0x63cd17d0),
      (0x63b08c3c,0x63b08d10),(0x635d9da0,0x635d9e8c),
      (0x635d9b28,0x635da034),(0x63b09210,0x63b0926e),(0x63b09280,0x63b092de))
DATA=(0x645a6018,0x645a5994,0x645025a0,0x645025d8,0x645a7c78,
      0x645a4370,0x645a2000,0x645a0000,0x645023a8,0x645614bc,0x63f78126,0x63b058ba)
GEOMETRIES=((21,33,75,58),(160,61,170,28),(2,5,11,44))

def replay(image, traced, shape, frame, count, wrapper, caller=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code=CODE+PREFIX_CODE if wrapper else CODE
    ex={p for lo,hi in code for p in range(lo&-4096,(hi+4095)&-4096,4096)}
    data=set(DATA)|{SEQUENCE}
    if wrapper:
        data.update(lo for lo,hi in IMAGE_READS)
        data.update((FORM_BSS,FORM_DATA,MASK))
    mutable={a&-4096 for a in (SEQUENCE,FORM_BSS,FORM_DATA,MASK)}
    for page in ex|{p&-4096 for p in data}:
        perms=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in ex else 0)|(u.UC_PROT_WRITE if page in mutable else 0)
        vm.mem_map(page,4096,perms)
        if page not in (FORM_BSS,MASK&-4096):
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
    if wrapper:
        vm.mem_write(MASK+0xe0,pack("<2I",0x800,0x52000))
    for page in CTX,STK,OUT,SRC:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(page,b"\xa5"*4096)
    seen=[]
    if traced:
        def observe(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in code),hex(pc)
            if pc in (0x63d9efb8,0x63d9c316,0x63da6490,0x63da64b0):
                seen.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        vm.hook_add(u.UC_HOOK_CODE,observe)
    def run(start,stop=STOP,**regs):
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        for reg,value in regs.items():
            vm.reg_write(REG[int(reg[1:])],value)
        try:
            vm.emu_start(start|1,stop,count=12000)
        except u.UcError as e:
            raise RuntimeError(f"from {start:#x}, pc={vm.reg_read(PC):#x}: {e}") from e
        assert vm.reg_read(PC)==stop,(hex(start),hex(vm.reg_read(PC)))
        return vm.reg_read(REG[0])
    def put(addr,*words):
        vm.mem_write(addr,pack(f"<{len(words)}I",*words))
    def word(addr):
        return unpack("<I",vm.mem_read(addr,4))[0]
    run(0x63da8008,r0=CTX+0xb4)
    run(0x63da8082,0x63da809c,r4=CTX,r5=CTX+0xb4,r8=POOL)
    run(0x63da7e7a,r0=UPSTREAM)
    node0=CTX+0xc0
    assert (word(LIST),word(LIST+4),word(LIST+8),word(LIST+12))==(LIST,LIST,0,CTX+0xb4)
    assert word(UPSTREAM)==0x645023a8
    for i in range(8):
        assert word(POOL+0x70*i)==0x645025a0
        assert vm.mem_read(POOL+0x70*i+0x14,8)==bytes(8)
    for i in range(count):
        obj=POOL+0x70*i
        source=UPSTREAM+0x1c*i
        values=tuple(x+3*i for x in frame)
        vm.mem_write(source+0x14,pack("<4H",*values))
        vm.mem_write(source+4,bytes((1+i%2,0))+pack("<H",320)+bytes(1))
        prior=word(SEQUENCE)
        run(0x63da6472,0x63da6482,r4=CTX)
        assert word(SP+4)==obj and word(obj+0x1c)==prior and word(SEQUENCE)==(prior+1)&0xffffffff
        assert bytes(vm.mem_read(obj+0x4c,2))==bytes(2)
        # Present the previous list iterator's selected upstream FaceBase.

        put(SP+0x18,source)
        run(0x63da648c,0x63da6494,r3=SP+0x18)
        assert vm.mem_read(obj+0x14,8)==pack("<4H",*values)
        node=node0+0xc*i
        run(0x63da63b4,0x63da63c2,r4=CTX+0xb4)
        assert vm.reg_read(REG[5])==node
        assert word(CTX+0xb4+8)==7-i
        put(SP+0x40,LIST)
        put(SP+0x44,obj)
        run(0x63da6416,0x63da6430,r0=node,r5=LIST,r6=SP+0x40,r7=SP+0x44)
        assert word(LIST+8)==i+1
        assert word(node0+0xc*i+8)==obj
    assert (word(LIST),word(LIST+4)) == ((node0,node0+0xc*(count-1)) if count else (LIST,LIST))
    w,h,tw,th=shape
    vm.mem_write(CTX+0x10,pack("<2H",w,h))
    w,h=w or 320,h or 240
    expected=bytearray(390)
    expected[0x20:0x22]=b"\xd2\x0b"
    expected[0x4c]=1
    if wrapper:
        date_offset,half_offset,score_offset=WRAPPERS[wrapper]
        source=bytearray(b"\x39"*64)
        pack_into("<I",source,4,OUT)
        pack_into("<2H",source,half_offset,tw,th)
        source[date_offset:date_offset+7]=pack("<H5B",2024,2,29,11,42,58)
        pack_into("<I",source,score_offset,1700)
        vm.mem_write(SRC,bytes(source))
        expected[:2]=image[0x63f0138c-BASE:0x63f0138e-BASE]
        pack_into("<2H",expected,2,94,0x102)
        expected[6:26]=b"2024:02:29 11:42:58\0"
        pack_into("<2H",expected,0x1a,th,tw)
        pack_into("<H",expected,0x32,0x25)
        expected[0x34:0x44]=image[0x63eb26e9-BASE:0x63eb26f9-BASE]
        pack_into("<I",expected,0x48,1700)
        pack_into("<H",expected,0x5c,0x21)
    else:
        vm.mem_write(OUT,bytes(expected))
    expected[0x30:0x32]=pack("<H",count)
    for i in range(count):
        x,y,c,d=(v+3*i for v in frame)
        A=(x*tw+w//2)//w
        B=(y*th+h//2)//h
        C=(c*tw+w//2)//w
        slot=94+37*i
        expected[slot:slot+8]=pack("<4H",B,A,C,C)
        expected[slot+12:slot+28]=b"\xff"*16
        expected[slot+30:slot+37]=bytes((0x80|((1+i%2)<<4),0,2+i%2,4,0,1,255))
    put(SP,CTX+0xa00)
    saved=[0x02504000+i for i in range(8)]
    vm.mem_write(CTX+0xa00,b"\0"*64)
    if caller and wrapper:
        saved[0] = SRC
    args={f"r{i+4}":x for i,x in enumerate(saved)}
    if wrapper:
        if caller:
            start, _, continuation = CALLERS[wrapper]
            assert run(start,continuation,r0=SRC,r1=CTX,**args)==390
        else:
            assert run(wrapper,r0=CTX,r1=SRC,**args)==390
        assert bytes(vm.mem_read(SRC,64))==source
    else:
        run(0x63d9ef0a,r0=CTX,r1=OUT,r2=tw,r3=th,**args)
    got=bytes(vm.mem_read(OUT,390))
    assert got==expected,[(i,b,c) for i,(b,c) in enumerate(zip(got,expected)) if b!=c]
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP
    if caller and wrapper==0x63b09210:
        assert bytes(vm.mem_read(SP+0x116,2))==source[0x22:0x24]
    assert [vm.reg_read(x) for x in REG[4:12]]==saved
    assert vm.mem_read(OUT+390,4096-390)==b"\xa5"*(4096-390)
    if traced:
        assert [x[1] for x in seen if x[0]==0x63d9efb8]==[POOL+i*0x70 for i in range(count)]
        assert [x[1] for x in seen if x[0]==0x63d9c316]==[UPSTREAM+i*0x1c for i in range(count)]+[POOL+i*0x70 for i in range(count)]
    return got.hex()

def checked_inputs(image_path, index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    index=Path(index_path).resolve()
    logical=verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        for key,size in ((0x63d9ef0a,1186),(0x63b09210,112),(0x63b09280,112)):
            rows=db.execute("select size,region,origins from function where va=?",(key,)).fetchall()
            assert rows==[(size,"code","prologue")]
        for wrapper,(_,site,_) in CALLERS.items():
            assert db.execute("select site_va from call_edge where callee_va=?",(wrapper,)).fetchall()==[(site,)]
        assert db.execute("select site_va from call_edge where callee_va=? order by site_va",(0x63d9ef0a,)).fetchall()==[(0x63b0924a,),(0x63b092ba,)]
    for vt,info,name in ((0x645025a0,0x645614bc,b"N6Camera2FC11DataOneshot8FaceDataE"),(0x645025d8,0x645614d0,b"N6Camera2FC9DataDummy8FaceDataE")):
        w=lambda a:unpack("<I",image[a-BASE:a-BASE+4])[0]
        assert w(vt-4)==info and w(vt+0x18)==0x63d9c317
        assert image[w(info+4)-BASE:].startswith(name+b"\0")
    return image, logical

def main():
    image, logical = checked_inputs(*sys.argv[1:])
    profiles=[]
    for traced in True,False:
        profiles.append([replay(image,traced,(w,h,tw,th),frame,count,wrapper)
                       for w,h,tw,th in ((320,240,320,240),(641,481,480,360),(4096,2160,640,480))
                       for frame in GEOMETRIES for count in (1,2) for wrapper in (0,*WRAPPERS)])
    assert profiles[0]==profiles[1]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,observed=profiles[0],hook_free=profiles[1]),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```

## exif_oneshot_capacity.py

```python
"""Check every stock Oneshot list population and both wrapper caller suffixes."""
import json
import sys
from exif_oneshot import CALLERS, IMAGE_SHA256, WRAPPERS, checked_inputs, replay

GEOMETRIES=((21,33,75,58),(160,61,90,28),(2,5,11,44))

def main():
    image, logical = checked_inputs(*sys.argv[1:])
    profiles=[]
    for traced in True,False:
        profiles.append([replay(image,traced,(w,h,tw,th),frame,count,wrapper,caller=True)
                       for w,h,tw,th in ((320,240,320,240),(0,481,480,360),(4096,0,640,480),(0,0,640,480))
                       for frame in GEOMETRIES for count in range(9) for wrapper in (0,*WRAPPERS)])
    assert profiles[0]==profiles[1]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,
                          observed=profiles[0],hook_free=profiles[1],
                          suffixes={hex(wrapper): tuple(map(hex, bounds)) for wrapper,bounds in CALLERS.items()},
                          marker_values=[1,2],frame_salt_per_record=3,
                          max_population=8,output_bytes=390),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```

## prefix_fences.py

```python
"""Original prefix code and stock data page fences from E2451."""
PREFIX_CODE = (
    (0x635d9b28,0x635d9b2c), (0x635d9b2e,0x635d9b5a), (0x635d9cd0,0x635d9cdc),
    (0x635d9ce0,0x635d9d0c), (0x635d9d10,0x635d9d6c), (0x635d9d84,0x635d9d9e),
    (0x63ab780c,0x63ab784c), (0x63ab7850,0x63ab7852), (0x63ab78f2,0x63ab796c),
    (0x63ab8098,0x63ab80bc), (0x63ab8108,0x63ab8178), (0x63ab8180,0x63ab81e0),
    (0x63ab81f8,0x63ab8200), (0x63ab877c,0x63ab8800), (0x63ab8804,0x63ab8858),
    (0x63ab9ecc,0x63ab9f60), (0x63abb638,0x63abb644), (0x63abb650,0x63abb65c),
    (0x63abb8ec,0x63abb8f6), (0x63abb8fc,0x63abb944), (0x63abb944,0x63abba46),
    (0x63abbafc,0x63abbb10), (0x63abbb44,0x63abbb54), (0x63abbb66,0x63abbb7c),
    (0x63abbb82,0x63abbb90), (0x63abbb94,0x63abbb96), (0x63abbc08,0x63abbc0e),
    (0x63abbc1a,0x63abbc30), (0x63abbc88,0x63abbc9a), (0x63abbc9c,0x63abbca6),
    (0x63abbeb0,0x63abbebe), (0x63abbeca,0x63abbeec), (0x63abbf0e,0x63abbf30),
    (0x63abc082,0x63abc0ce), (0x63abc0f6,0x63abc11c), (0x63abc150,0x63abc16a),
    (0x63abc438,0x63abc44a), (0x63abc4ec,0x63abc500), (0x63abc554,0x63abc570),
    (0x63abc6c0,0x63abc6fa), (0x63abc7e6,0x63abc812), (0x63abc85e,0x63abc87e),
    (0x63abcab6,0x63abcac6), (0x63abcdc0,0x63abce3c), (0x63abdc22,0x63abdc2c),
    (0x63abdc92,0x63abdca8), (0x63abfdb0,0x63abfeb4), (0x63ac2778,0x63ac2794),
    (0x63ac4100,0x63ac4104), (0x63ac4116,0x63ac412c), (0x63ac4160,0x63ac4192),
    (0x63ac4510,0x63ac4570), (0x63ac4580,0x63ac45a6), (0x63ac45b4,0x63ac45cc),
    (0x63b08c3c,0x63b08c42), (0x63b08c5e,0x63b08c6a), (0x63b08c74,0x63b08c7a),
    (0x63b08c96,0x63b08ca2), (0x63b08cac,0x63b08cb2), (0x63b08cce,0x63b08cda),
    (0x63b08ce4,0x63b08d0c), (0x63b08d10,0x63b08e42), (0x63b08e54,0x63b08f7e),
    (0x63b08f90,0x63b090ba), (0x63b090cc,0x63b091fe), (0x63b1bdc4,0x63b1bde8),
    (0x63dac866,0x63dac87a), (0x63dac88a,0x63dac88e),
)
IMAGE_READS = (
    (0x63abba66,0x63abba68), (0x63abba6a,0x63abba6c), (0x63abba6e,0x63abba70),
    (0x63abbace,0x63abbad0), (0x63abcc40,0x63abcc44), (0x63b08d0c,0x63b08d10),
    (0x63b08e44,0x63b08e54), (0x63b08f80,0x63b08f90), (0x63b090bc,0x63b090cc),
    (0x63b09200,0x63b09210), (0x63b1bde8,0x63b1bdf0), (0x63e39d38,0x63e39d39),
    (0x63e3adb0,0x63e3adda), (0x63e3addc,0x63e3ade8), (0x63eb26e8,0x63eb26fc),
    (0x63f0138c,0x63f0138e), (0x63f700c0,0x63f700de), (0x643aa2c0,0x643aa2c4),
    (0x643b65b8,0x643b65c0), (0x6455e6d4,0x6455e6dc), (0x6455e734,0x6455e738),
    (0x6455e740,0x6455e748), (0x645a5c6c,0x645a5c70),
)
```
