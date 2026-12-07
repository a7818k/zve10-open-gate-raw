# E2582 — Oneshot face attribute selection and type-two EXIF records

A DataOneshot face previously linked by the [E2580](2580-avcam-oneshot-face-list-population-and-exif-metadata.md) native population path can become an ordinary EXIF type-two record. The original attribute updater matches the native member sequence ID, copies 40 numerical bytes from the context into the face member, evaluates its signed validity fields, and writes the record type. Both original stock extracts return with all 390 expected EXIF bytes. This packet leaves the separate E2580 verifier and receipts intact.

## Native attribute selection

The stock updater is `0x63b061d4`, reached from the indexed original BL at `0x63b245e0`. E2582 starts its ordinary per-member window at `0x63b06228` with the actual linked node cursor and one staged context attribute record. The original instructions clear the current type, compare the member sequence word at `+0x1c` with context `+0x85c`, and copy context `+0x81c…+0x843` into that member at `+0x24…+0x4b`. This original path passes item `+0x24` at BL `0x63b062cc`. The original validity routine at `0x63d9cfba` tests three signed halfwords strictly positive, at item offsets `+0x42,+0x28,+0x2e`. Its successful result causes the original byte store at `0x63b062d8` to write 2 at item `+0x4d`. The fixture stages the three positive validity fields, both box records, angle, signed score and matched sequence reference in the original context buffer. It does not write the output type or box bytes directly into the populated face member.

The native producer and linked-node construction follow E2580, including the split around external application lock calls. Source rectangle values, prior-list cursor selection and the selected updater context record remain staged as explicit inputs. The earlier updater gate, unmatched IDs, optional context sidecar, marker values 1–3, and physical detector source are outside this run. The native reset leaves marker zero. The order and identity of the original getter and score calls are separately observed.

## Serialized bytes and controls

The direct writer `0x63d9ef0a` runs with `0xd0` and `0xd2` at destination `+0x20`, toggling only virtual geometry bit 1. Both wrappers `0x63b09210` and `0x63b09280` run their actual `0xd2` prefix. With bit 1 set, slot bytes `+0…+7` contain the independently scaled stock getter group in `B,A,C,C` order, and with bit 1 clear those bytes stay zero. Both flags retain the other two coordinate groups at `+12` and `+20`; each group uses [E2273](2273-avcam-exif-face-box-normalization.md)'s independently rounded `y0,x0,y1,x1` values.

The score is predicted from the signed raw score and the 20 stock knots, using independent quotient rounding. The slot byte at `+8` sets 0x80 for type two and adds 0x40 when the signed score exceeds 250. Scores −1100, 300 and 1400 cross that threshold. For the directed angles −21, 12 and +21, the slot byte at `+28` is respectively 0xc0, 0x80 and 0xa0 with the threshold 20. The model also checks group, marker, count, untouched output, saved registers and original returns. Nothing is modeled by replacing a native call. The original masked metadata reporter path executes.

Each extraction and profile verifies 72 complete returns, 18 per route. The cases cross three positive source/target dimension pairs, three frames and one or two nodes. Code observation and a fresh zero-hook VM agree on every output. Both extraction receipts are byte-identical with SHA-256 `4e07b1688840dbf8e5652284c687195b52aff97ea59e14dd1a790f5a0c10f4ad`.

This adds no grade. The EXIF owners retain [E2449](2449-avcam-populated-exif-trailer-records.md)/[E2451](2451-avcam-populated-exif-wrapper-geometry-handoff.md) DECOMPILED. The partial updater already has [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED, and the score is a separate [E1872](1872-avcam-fc-exif-face-score-returns.md) row. The three-positive predicate has no exact [E2450](2450-avcam-makernote-parent-field-windows.md) fixed row, despite eight indexed native callers. The other EXIF list at context `+0xa8` remains open.

The combined three-type result and the subsequent grades for these Oneshot owners are recorded in [E2584](2584-avcam-oneshot-exif-three-record-types-and-wrapper-returns.md).

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exif_attributes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exif_attributes.py` | `4e07b1688840dbf8e5652284c687195b52aff97ea59e14dd1a790f5a0c10f4ad` |

## exif_attributes.py

```python
"""Verify the DataOneshot producer and the EXIF frame handoff on stock bytes."""
from bisect import bisect_right
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into,unpack
import json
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
CODE=((0x63da8008,0x63da801a),(0x63da7fce,0x63da8008),(0x63da8082,0x63da809c),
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
      (0x635d9b28,0x635da034),(0x63b06228,0x63b062e6),(0x63d9d0f6,0x63d9d0fc),
      (0x63d9cfba,0x63d9cfe0),(0x63b0a084,0x63b0a0fe),(0x63b09210,0x63b0926e),(0x63b09280,0x63b092de))
DATA=(0x645a6018,0x645a5994,0x645025a0,0x645025d8,0x645a7c78,
      0x645a4370,0x645a2000,0x645a0000,0x645023a8,0x645614bc,0x63f78126,0x63b058ba)
WIDTHS=(320,641,4096)
GEOMETRIES=((21,33,75,58),(160,61,170,28),(2,5,11,44))

def score(image,raw):
    knots,values=zip(*(unpack("<hB",image[0x63e69a2c-BASE+4*i:0x63e69a2c-BASE+4*i+3])
                       for i in range(20)))
    j=bisect_right(knots,raw)
    if j in (0,len(knots)):
        return values[0 if j==0 else -1]
    span=knots[j]-knots[j-1]
    delta=(raw-knots[j-1])*(values[j]-values[j-1])
    return values[j-1]+(2*delta+span)//(2*span)


def replay(image,traced,shape,frame,count,wrapper,enabled):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    code=CODE+PREFIX_CODE
    ex={p for lo,hi in code for p in range(lo&-4096,(hi+4095)&-4096,4096)}
    data=set(DATA)|{SEQUENCE,FORM_BSS,FORM_DATA,MASK,0x63e69a2c}
    data.update(lo for lo,hi in IMAGE_READS)
    mutable={a&-4096 for a in (SEQUENCE,FORM_BSS,FORM_DATA,MASK)}
    for page in ex|{p&-4096 for p in data}:
        perms=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in ex else 0)|(u.UC_PROT_WRITE if page in mutable else 0)
        vm.mem_map(page,4096,perms)
        if page not in (FORM_BSS,MASK&-4096):
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_write(MASK+0xe0,pack("<2I",0x800,0x52000))
    for page in CTX,STK,OUT,SRC:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(page,b"\xa5"*4096)
    seen=[]
    if traced:
        def observe(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in code),hex(pc)
            if pc in (0x63d9efb8,0x63d9c316,0x63da6490,0x63da64b0,0x63b062cc,0x63b0a084):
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
        vm.mem_write(source+4,bytes((i+1,0))+pack("<H",320)+bytes(1))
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
    assert word(LIST)==node0 and word(LIST+4)==node0+0xc*(count-1),(count,hex(word(LIST)),hex(word(LIST+4)),hex(node0))
    w,h,tw,th=shape
    vm.mem_write(CTX+0x10,pack("<2H",w,h))
    kinds=[]
    for i in range(count):
        obj=POOL+0x70*i
        node=node0+0xc*i
        x,y=w//4+11*i,h//5+7*i
        first=(x,y,x+23,y+17)
        second=(x+4,y+3,x+31,y+23)
        raw_score=(-1100,300,1400)[GEOMETRIES.index(frame)]
        angle=(-21,12,21)[GEOMETRIES.index(frame)]
        patch=bytearray(0x44)
        for offsets,box in (((0x24,0x26,0x2a,0x2c),first),
                            ((0x34,0x36,0x3a,0x3c),second)):
            for offset,value in zip(offsets,box):
                pack_into("<H",patch,offset-0x24,value)
        for offset,value in ((0x28,23),(0x2e,17),(0x38,27),(0x3e,20),(0x40,raw_score),(0x42,1),(0x4a,angle)):
            pack_into("<h",patch,offset-0x24,value)
        pack_into("<I",patch,0x40,word(obj+0x1c))
        vm.mem_write(CTX+0x81c,bytes(patch[:0x40]))
        put(CTX+0x85c,word(obj+0x1c))
        vm.mem_write(CTX+0x858,b"\0")
        put(SP+0xc,node)
        run(0x63b06228,0x63b062e4,r4=CTX,r6=1)
        assert vm.mem_read(obj+0x24,0x28)==patch[:0x28]
        assert vm.mem_read(obj+0x4d,1)==b"\x02"
        kinds.append((first,second,raw_score,angle))

    expected=bytearray(390)
    expected[0x20:0x22]=bytes((0xd2 if enabled else 0xd0,0xb))
    expected[0x4c]=1
    if wrapper:
        date_offset,half_offset,score_offset=WRAPPERS[wrapper]
        source=bytearray(b"\x39"*64)
        pack_into("<I",source,4,OUT)
        pack_into("<2H",source,half_offset,tw,th)
        source[date_offset:date_offset+7]=pack("<H5B",2024,2,29,11,42,58)
        pack_into("<I",source,score_offset,1700)
        pack_into("<hH",source,0x1c if wrapper==0x63b09210 else 0x28,250,20)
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
        if enabled:
            expected[slot:slot+8]=pack("<4H",B,A,C,C)
        first,second,raw_score,angle=kinds[i]
        for j,(x0,y0,x1,y1) in enumerate((first,second)):
            expected[slot+12+8*j:slot+20+8*j]=pack("<4H",(y0*th+h//2)//h,(x0*tw+w//2)//w,
                                                  (y1*th+h//2)//h,(x1*tw+w//2)//w)
        expected[slot+8]=0x80|(0x40 if raw_score>250 else 0)
        expected[slot+28]=0x80 | (0x20 if angle>20 else 0x40 if angle < -20 else 0)
        expected[slot+30:slot+37]=bytes((0x80|((i+1)<<4),0,i+2,4,0,1,score(image,raw_score)))
    put(SP,CTX+0xa00)
    saved=[0x02504000+i for i in range(8)]
    vm.mem_write(CTX+0xa00,pack("<hH",250,20)+bytes(60))
    args={f"r{i+4}":x for i,x in enumerate(saved)}
    if wrapper:
        assert run(wrapper,r0=CTX,r1=SRC,**args)==390
        assert bytes(vm.mem_read(SRC,64))==source
    else:
        run(0x63d9ef0a,r0=CTX,r1=OUT,r2=tw,r3=th,**args)
    got=bytes(vm.mem_read(OUT,390))
    assert got==expected,[(i,b,c) for i,(b,c) in enumerate(zip(got,expected)) if b!=c]
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP
    assert [vm.reg_read(x) for x in REG[4:12]]==saved
    assert vm.mem_read(OUT+390,4096-390)==b"\xa5"*(4096-390)
    if traced:
        assert [x[1] for x in seen if x[0]==0x63d9efb8]==([POOL+i*0x70 for i in range(count)] if enabled else [])
        assert [x[1] for x in seen if x[0]==0x63b062cc]==[POOL+i*0x70+0x24 for i in range(count)]
        assert [x[1] for x in seen if x[0]==0x63b0a084]==[raw&0xffffffff for _,_,raw,_ in kinds]
        assert [x[1] for x in seen if x[0]==0x63d9c316]==[UPSTREAM+i*0x1c for i in range(count)]+([POOL+i*0x70 for i in range(count)] if enabled else [])
    return got.hex()

def main():
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    for vt,info,name in ((0x645025a0,0x645614bc,b"N6Camera2FC11DataOneshot8FaceDataE"),(0x645025d8,0x645614d0,b"N6Camera2FC9DataDummy8FaceDataE")):
        w=lambda a:unpack("<I",image[a-BASE:a-BASE+4])[0]
        assert w(vt-4)==info and w(vt+0x18)==0x63d9c317
        assert image[w(info+4)-BASE:].startswith(name+b"\0")
    profiles=[]
    for traced in True,False:
        profiles.append([replay(image,traced,(w,h,tw,th),frame,count,wrapper,enabled)
                       for w,h,tw,th in ((320,240,320,240),(641,481,480,360),(4096,2160,640,480))
                       for frame in GEOMETRIES for count in (1,2) for wrapper,enabled in ((0,False),(0,True),*((entry,True) for entry in WRAPPERS))])
    assert profiles[0]==profiles[1]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,observed=profiles[0],hook_free=profiles[1]),sort_keys=True,indent=2))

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
