# E2585 — Stock DataDummy clearing and both EXIF wrapper returns

The stock PanoramaFaceMeta route uses a concrete DataDummy context and always clears its list before the EXIF call. FeatureCaptureDummy performs the same operation on a different native context. E2585 traces both original routes through their own wrappers and compares all 390 destination bytes. The two stock callers supply empty lists. The output is the ordinary zero-face EXIF record with the feature's generated 94-byte prefix.

| Stock route | Context | Native entry | Clear call | Feature transfer | EXIF wrapper | Writer |
| --- | --- | --- | --- | --- | --- | --- |
| PanoramaFaceMeta | `0x643b8918` | `0x63b0f9c0` | `0x63b0fa18` | `0x63b0fa6e → 0x63dabc3c` | `0x63b09360` | `0x63d9f3e8` |
| CaptureDummy | `0x643b85ac` | `0x63b0f858` | `0x63b0f8d4` | `0x63b0f986 → 0x63daa628` | `0x63b092f0` | `0x63d9f3e8` |

## Original context and caller provenance

The stock PanoramaFaceMeta entry begins six bytes before fixed row `0x63b0f9c6`. The uninitialized branch, the unconditional clear and the feature handoff all resolve the same native context through independent PC-relative literals at `0x63b0fa84`, `0x63b0fa94` and `0x63b0faa0`. The analogous CaptureDummy literals are `0x63b0f9a0`, `0x63b0f9b0` and `0x63b0f9bc`. The clear is outside the initializer-guard branch in both cases. Between clear and feature handoff, the native callers only prepare their separate EXIF request records and ordinary dimension/threshold fields. They perform no insertion into either context. The FeaturePanoramaFaceMeta handoff is a native Thumb `b.w`, which explains why it is absent from the [E2450](2450-avcam-makernote-parent-field-windows.md) BL-edge set.

The common constructor `0x63da8210` sets up a node pool at context `+0x3c`, self-links the sentinel at `+0xa8`, sets its count and allocator pointer to zero, and initializes eight real 0x50-byte objects at `+0xb8`. Their native constructors install the DataDummy::FaceData address point `0x645025d8`. The pool's presence alone does not publish an item. The original clear at `0x63da817e` resets the list to its sentinel and zero count. The native wrappers receive these exact initialized contexts. The writer emits count zero and clears its 296-byte trailer. Its virtual geometry flag is set by the stock prefixes, so the sentinel is what keeps execution from reaching the populated geometry branch.

On both stock extracts a full halfword-oriented Thumb scan finds the documented immediate transfers and no other immediate transfers of the measured kinds to the two feature methods, the two wrappers or the writer. Aligned raw pointer aliases for the feature methods are confined to their respective stock address points `0x64502968` and `0x645029d8`. The aligned words `0x64561848` and `0x645617e4` identify the two native API roots. No aligned absolute pointers to either wrapper or the writer were found. These scans concern the stock image and literal/immediate forms. The packet makes no statement about a dynamically supplied alternative context from outside these two API paths.

## Original return and independent bytes

Each trial first calls the original DataDummy initializer at the stock context address and the original Feature request constructor at its stock address. The guards are then staged as initialized, avoiding separate lifecycle registration. Parent entry is the real native prefix in each case. The parent then runs its original clear, record staging, feature handoff, wrapper and trailer. No populated list pointer, synthetic geometry or generated handler is installed.

The independent byte oracle uses the expected stock header bytes, input calendar stamp, target dimension order and unsigned prefix score, then predicts count zero and 296 zero trailer bytes. Each route crosses four valid target dimension pairs, three calendar cases and scores 0, 1700 and 65535. Both original wrapper continuations return r0 equal to 390. The observer checks exact clear, feature, wrapper and writer context and destination arguments and sees no payload dispatch. Hook-free controls independently reach the original continuation and check output, destination canaries, source preservation and the entire native context. Each profile has 36 complete returns per route, 72 per extraction. The full receipts match across extracts with SHA-256 `893d393ee54a16174a85bb032f39d718aee0eee589a78cfd5e53e24aa609293b`.

Panorama returns from the wrapper to `0x63dabc48`. The final original tail steps then restore the stack and prepare `r0 = 0x643b84e8` at the message boundary `0x63b1d0b0`. The message function is outside execution. CaptureDummy returns from its wrapper to `0x63daa638` before the feature's separate secondary output operations. Both replays stop at the specified native continuations.

## Exact rows and grade scope

The corrected E2450 fixed keys, image byte spans and even/odd and decimal aliases were audited at `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `ccc22625`. [E1868](1868-avcam-fc-exif-zero-face-trailers.md) is the exact prior DECOMPILED credit for both 112-byte wrappers. [E2271](2271-avcam-exif-face-record-iteration.md) is the exact prior DECOMPILED credit for the 1,180-byte writer.

| Fixed key | Existing | Recommendation |
| --- | --- | --- |
| `0x63b092f0` | DECOMPILED | SPEC_READY for the sole witnessed ordinary CaptureDummy caller with its initialized, cleared DataDummy list. |
| `0x63b09360` | DECOMPILED | SPEC_READY for the sole witnessed ordinary PanoramaFaceMeta caller with its initialized, cleared DataDummy list. |
| `0x63d9f3e8` | DECOMPILED | Retain DECOMPILED. The populated geometry path still needs an original caller with an inhabited list. |

No ordinary stock route populating either of these DataDummy lists was found. Consequently the populated `+0xa8` geometry handler remains outside the demonstrated domain, despite its compiled branch and the type-specific pool. [E2449](2449-avcam-populated-exif-trailer-records.md) and [E2469](2469-avcam-enabled-exif-face-rectangle-encoding.md) continue to supply previous numerical evidence for prepared records. This packet does not turn those prepared records into an attributed populated caller. It claims no new grade for the contexts, feature methods, outer API roots or tags.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in exif_datadummy exif_datadummy_provenance; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `exif_datadummy.py` | `893d393ee54a16174a85bb032f39d718aee0eee589a78cfd5e53e24aa609293b` |
| `exif_datadummy_provenance.py` | `a526af5234bf584a703162626dd2938c54617dc5f6a197b94cc3302065979da2` |

## exif_datadummy.py

```python
"""Verify the original DataDummy contexts through both native EXIF wrappers."""
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index
# Original prefix code and stock page fences from E2451.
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

BASE=0x635c6000
RET=0x14000000
PRIVATE=0x23000000
SRC,SET,OUT,STACK=(PRIVATE+i*4096 for i in range(4))
SP=STACK+0xe00
CONTEXT_PAGE=0x643b8000
FORM_BSS,FORM_DATA=0x643aa000,0x6455e000
MASK=0x643b64d8
STOCK_CONFIG=0x6443a11e
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
PC=a.UC_ARM_REG_PC
WRITER=0x63d9f3e8
ROWS={
    "panorama": (0x63b0f9c0,0x63b0f9c6,0x643b8918,0x643b84d4,0x63b0ef14,
                 0x63b0fa18,0x63dabc3c,0x63b09360,0x63dabc48,0x0c,0x08,0x1c,
                 (0x63b0fa78,0x63b0f9dc),(0x63b0fa90,0x63b0fa18)),
    "capture": (0x63b0f858,0x63b0f858,0x643b85ac,0x643b8c58,0x63b0ef34,
                0x63b0f8d4,0x63daa628,0x63b092f0,0x63daa638,0x0c,0x08,0x20,
                (0x63b0f99c,0x63b0f8a4),(0x63b0f9ac,0x63b0f8d4)),
}
SLOTS=(
    (0x63b0fa84,0x63b0f9f8,0x643b8918),(0x63b0fa94,0x63b0fa1a,0x643b8918),
    (0x63b0faa0,0x63b0fa6a,0x643b8918),(0x63b0fa9c,0x63b0fa3c,0x643b84d4),
    (0x63b0f9a0,0x63b0f8b4,0x643b85ac),(0x63b0f9b0,0x63b0f8d6,0x643b85ac),
    (0x63b0f9bc,0x63b0f94c,0x643b85ac),(0x63b0f9b8,0x63b0f8f8,0x643b8c58),
)
CODE=PREFIX_CODE+(
    (0x63da8210,0x63da8232),(0x63da81c4,0x63da8210),(0x63da7fb6,0x63da7fce),
    (0x63da7ef6,0x63da7f32),(0x63b0efd8,0x63b0eff0),
    (0x63b0520c,0x63b05250),(0x63763b78,0x63763b90),
    (0x63da811c,0x63da81c4),(0x63da7ee4,0x63da7ef6),
    (0x63b0eefc,0x63b0ef0a),(0x63b0ef14,0x63b0ef2c),(0x63b0ef34,0x63b0ef4c),
    (0x63b0f858,0x63b0f98a),(0x63b0f9c0,0x63b0fa72),(0x63b1b6ec,0x63b1b702),
    (0x63da7b4e,0x63da7d24),
    (0x63dabc3c,0x63dabc54),(0x63daa628,0x63daa638),
    (0x63b09360,0x63b093be),(0x63b092f0,0x63b0934e),
    (0x63d9f3a6,0x63d9f882),(0x63d9eeec,0x63d9eef0),
    (0x63ab8800,0x63ab8804),(0x63ab8858,0x63ab8878),
)
DATA=(0x645a5994,0x645a4780,0x645a76f8,0x645aa2c8,0x645a7dac,0x645a4370,
      0x645a33d4,0x645a5c6c,0x644fa518,0x645025d8,CONTEXT_PAGE,
      STOCK_CONFIG,FORM_BSS,FORM_DATA,MASK)

def replay(image,label,fields,date,score,traced):
    entry,key,ctx,record,constructor,clear,feature,wrapper,resume,_,_,_,*guards=ROWS[label]
    v=lambda address:unpack_from("<I",image,address-BASE)[0]
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
    literal_pages={p&-4096 for p in (*DATA,*(lo for lo,hi in IMAGE_READS))}
    mutable={a&-4096 for a in (CONTEXT_PAGE,STOCK_CONFIG,FORM_BSS,FORM_DATA,MASK)}
    for page in pages|literal_pages:
        perm=u.UC_PROT_READ|(u.UC_PROT_EXEC if page in pages else 0)|(u.UC_PROT_WRITE if page in mutable else 0)
        vm.mem_map(page,4096,perm)
        if page not in (FORM_BSS,MASK&-4096):
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_write(MASK+0xe0,pack("<2I",0x800,0x52000))
    for page in SRC,SET,OUT,STACK:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.mem_write(page,b"\xa5"*4096)
    calls=[]
    if traced:
        def observe(vm,pc,width,_):
            assert any(lo<=pc and pc+width<=hi for lo,hi in CODE),hex(pc)
            if pc in (clear,feature,wrapper,WRITER,0x63d9f494,0x63d9c316):
                calls.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
        vm.hook_add(u.UC_HOOK_CODE,observe)
    def run(start,stop,first,second=0):
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RET|1)
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(REG[0],first)
        vm.reg_write(REG[1],second)
        try:
            vm.emu_start(start|1,stop,count=20000)
        except u.UcError as e:
            raise RuntimeError(f"from {start:#x}, pc={vm.reg_read(PC):#x}: {e}") from e
        assert vm.reg_read(PC)==stop,(hex(start),hex(vm.reg_read(PC)))
        return vm.reg_read(REG[0])
    def word(address):
        return unpack_from("<I",vm.mem_read(address,4))[0]
    assert run(0x63da8210,RET,ctx)==ctx
    assert run(constructor,RET,record)==record
    assert word(record)==(0x645029d8 if label=="panorama" else 0x64502968)
    head=ctx+0xa8
    for i in range(8):
        item=ctx+0xb8+0x50*i
        assert word(item)==0x645025d8
        assert vm.mem_read(item+0x14,8)==bytes(8)
    for slot,pc in guards:
        vm.mem_write(v(slot)+pc,pack("<I",1))
    vm.mem_write(STOCK_CONFIG+0xda,pack("<2H",1350,20))
    vm.mem_write(SET+0x438,pack("<I",score))
    source=bytearray(4096)
    offset=4 if label=="panorama" else 0x40
    pack_into("<I2H",source,offset,OUT,*fields)
    source[offset+8:offset+15]=pack("<H5B",*date)
    if label=="capture":
        pack_into("<H",source,8,65535)
    vm.mem_write(SRC,bytes(source))
    old_ctx=bytes(vm.mem_read(ctx,0x338))
    assert run(entry,resume,SET,SRC)==390
    assert vm.reg_read(a.UC_ARM_REG_SP)==SP-(8 if label=="panorama" else 0x88)
    assert bytes(vm.mem_read(ctx,0x338))==old_ctx
    assert vm.mem_read(head,16)==pack("<4I",head,head,0,0)
    assert bytes(vm.mem_read(SRC,4096))==source
    expected=bytearray(390)
    expected[:2]=image[0x63f0138c-BASE:0x63f0138e-BASE]
    pack_into("<2H",expected,2,94,0x102)
    year,month,day,hour,minute,second=date
    expected[6:26]=f"{year:04d}:{month:02d}:{day:02d} {hour:02d}:{minute:02d}:{second:02d}".encode()+b"\0"
    pack_into("<2H",expected,0x1a,*reversed(fields))
    expected[0x20:0x22]=b"\xd2\x0b"
    pack_into("<H",expected,0x32,0x25)
    expected[0x34:0x44]=image[0x63eb26e9-BASE:0x63eb26f9-BASE]
    pack_into("<I",expected,0x48,score)
    expected[0x4c]=1
    pack_into("<H",expected,0x5c,0x21)
    got=bytes(vm.mem_read(OUT,390))
    assert got==expected,[(i,b,c) for i,(b,c) in enumerate(zip(got,expected)) if b!=c]
    assert vm.mem_read(OUT+390,4096-390)==b"\xa5"*(4096-390)
    if traced:
        assert calls==[(clear,ctx,calls[0][2]),(feature,record,ctx),(wrapper,ctx,record),(WRITER,ctx,OUT)],calls
    if label=="panorama":
        # Observe the pre-send argument after the complete wrapper return.
        # The external message function itself is not executed.
        vm.emu_start(resume|1,0x63b1d0b0,count=8)
        assert vm.reg_read(PC)==0x63b1d0b0
        assert vm.reg_read(REG[0])==record+0x14
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
    return got.hex()

def main():
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    for literal,pc,expected in SLOTS:
        assert unpack_from("<I",image,literal-BASE)[0]+pc==expected
    index=Path(sys.argv[2]).resolve()
    db=sqlite3.connect(index.as_uri()+'?mode=ro',uri=True)
    for entry,site,caller in ((WRITER,0x63b0939a,0x63b09360),(WRITER,0x63b0932a,0x63b092f0),
                               (0x63b09360,0x63dabc44,0x63dabc3c),(0x63b092f0,0x63daa634,0x63daa628)):
        assert db.execute('select * from call_edge where site_va=?',(site,)).fetchall()==[(site,caller,entry,"bl")]
    outputs={}
    for traced in (True,False):
        outputs["traced" if traced else "hook_free"]={
            label:[replay(image,label,fields,date,score,traced)
                   for fields in ((320,240),(641,481),(1920,1080),(1794,240))
                   for date in ((2000,1,1,0,0,0),(2024,2,29,11,42,58),(2096,2,29,23,59,59))
                   for score in (0,1700,65535)]
            for label in ROWS
        }
    assert outputs["traced"]==outputs["hook_free"]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,**outputs),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```

## exif_datadummy_provenance.py

```python
"""Find stock direct transfers and aligned pointer aliases for the EXIF roots."""
from hashlib import sha256
from pathlib import Path
from struct import iter_unpack,pack,unpack_from
from bisect import bisect_right
import json
import re
import sqlite3
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
data=Path(sys.argv[1]).read_bytes()
assert len(data)==16674456 and sha256(data).hexdigest()==IMAGE_SHA256
verify_index(sys.argv[2])
db=sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True)
targets=(0x63b0f858,0x63b0f9c0,0x63b0f9c6,0x63dabc3c,0x63daa628,0x63b09360,0x63b092f0,0x63d9f3e8)
branches={target:[] for target in targets}
functions=db.execute('select va,size from function where region="code" order by va').fetchall()
pcs=[x for x,n in functions]
md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
def decode(site,target):
    i=next(md.disasm(data[site-BASE:site-BASE+4],site,count=1),None)
    if i and i.mnemonic.startswith("b") and i.op_str==f"#{target:#x}":
        owner,size=functions[max(0,bisect_right(pcs,site)-1)]
        branches[target].append((hex(site),i.mnemonic,hex(owner) if owner<=site<owner+size else None))

old=None
for offset,(half,) in enumerate(iter_unpack("<H",data[:len(data)&~1])):
    pc=BASE+2*offset
    if half&0xf800==0xe000:
        displacement=(half&0x7ff)*2
        if displacement>=2048:
            displacement-=4096
        target=pc+4+displacement
        if target in branches:
            decode(pc,target)
    if old is not None and old&0xf800==0xf000:
        kind=half&0xd000
        s,j1,j2=old>>10&1,half>>13&1,half>>11&1
        if kind in (0x9000,0xd000):
            displacement=(s<<24)|((1^(j1^s))<<23)|((1^(j2^s))<<22)|((old&0x3ff)<<12)|((half&0x7ff)<<1)
            target=pc+2+displacement-(s<<25)
        elif kind==0x8000 and ((old>>6)&15)<14:
            displacement=(s<<20)|(j2<<19)|(j1<<18)|((old&0x3f)<<12)|((half&0x7ff)<<1)
            target=pc+2+displacement-(s<<21)
        else:
            target=None
        if target in branches:
            decode(pc-2,target)
    old=half
out={}
for address in targets:
    pointers={}
    for mode in 0,1:
        hits=[hex(BASE+m.start()) for m in re.finditer(re.escape(pack("<I",address|mode)),data) if m.start()%4==0]
        if hits:
            pointers[hex(address|mode)]=hits
    out[hex(address)]={"raw_aligned_pointers":pointers,"thumb_decoded_immediate_branches":branches[address]}
assert ("0x63b0fa6e","b.w","0x63b0f9c6") in branches[0x63dabc3c]
print(json.dumps(out,indent=2,sort_keys=True))
```
