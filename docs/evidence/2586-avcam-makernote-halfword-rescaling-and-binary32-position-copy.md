# E2586 — MakerNote halfword rescaling and binary32 position construction

Two exact S9R keys support **UNMAPPED → SPEC_READY** for ordinary typed records. One rescales four halfwords in a short photographic history record. The other constructs each of three typed binary32 points used by the original long record copy.

## Short history and metering rescaling

The verified MakerNote window starts at `0x63b004c8` inside the [E2583](2583-avcam-makernote-three-slot-history-order-and-payloads.md) short serializer. It computes the original stack-record argument for slot 0, 1 or 2, supplies target mode 0, and executes the BL at `0x63b004d2` to `0x63d98080`. The original continuation through `0x63b0052a` writes all five halfwords in little-endian order to destination +0x1b6 plus ten bytes per slot. The separate metering window beginning at `0x63d993ac` takes the target mode from its staged configuration record +8. It calls the same native entry at `0x63d993b0`, tests the success result, and publishes the selected mode at `0x63d993c2`. The metering window stops at `0x63d993c4` before subsequent geometry. [E2583](2583-avcam-makernote-three-slot-history-order-and-payloads.md) · [E1948](1948-avcam-metering-region-selection.md)

With source mode `s` and target mode `t` in 0–4, the original uses the two mode tables to form the dyadic factor `2^(s−t)`. For each of the unsigned halfwords at +8, +0xa, +0xc and +0xe, it truncates the scaled value and stores the low 16 bits. Each modeled multiplication is exact in binary32 before the truncating conversion because the inputs are u16 and the multiplier is a power of two. The integer oracle computes `floor(value × 2^s / 2^t) modulo 65536` independently. It preserves the halfword at +0x10, writes target mode to +0, and expects r0 = 1. The proof covers all 25 valid mode pairs, large values that wrap upon narrowing, and fractional values that truncate. The ordinary MakerNote path covers all five source modes, each of the three positions, and distinct fifth-halfword sentinels. Both invalid-mode guards are outside the admitted typed modes.

## Long history binary32 points

The native long typed region copy at `0x63d98314` calls the original point constructor at `0x63b00550` using BLs `0x63d98336`, `0x63d98342` and `0x63d98350`. The paired arguments point to the aligned embedded records at offsets +0x24, +0x30 and +0x3c. The constructor installs stock `Camera::FC::PositionBase<float>` table word `0x644fa560` through the original relocation at `0x645a4ab0`, and copies the two binary32 words in their original order. [E2232](2232-avcam-aed-orientation-bins-and-typed-region-copy.md) identifies the typed enclosing copy and E2583 reaches the constructor through the long history exchange. Here the original copy runs through all three nested returns and its own return. The oracle independently assembles the entire destination, including outer fields and preserved holes, and verifies the exact three stores per point. Valid source coordinates include signed zero, finite extrema, subnormals and fractional values. The proof admits disjoint aligned source and destination storage. [E2232](2232-avcam-aed-orientation-bins-and-typed-region-copy.md) · [E2583](2583-avcam-makernote-three-slot-history-order-and-payloads.md)

Each extraction gives 60 MakerNote caller windows, 100 metering caller windows, and 32 complete long typed copy returns. The 192 observed cases include 160 original rescaler returns and 96 point constructor returns, followed by 192 matching windows in a separate guest with no hooks. The observed paths check actual arguments, child return PC, preserved registers, SP, exact ordered stores, and all 62 admitted rescaler instruction starts and all 12 point start addresses. The control checks the actual output, staged inputs, complete destination pages and stack canaries. Original ROM is image-matched, with private numerical fixtures supplying the caller live-ins.

## Exact credit

| Fixed key | Native entry | Bytes | Main `3f861ca7` | Topic `ccc22625` | Proposal |
| --- | --- | ---: | --- | --- | --- |
| `0x63d98082` | `0x63d98080` | 196 | UNMAPPED | UNMAPPED | SPEC_READY |
| `0x63b00552` | `0x63b00550` | 32 | UNMAPPED | UNMAPPED | SPEC_READY |

Both pins have zero exact ledger owner matches after checking the fixed/native keys, odd and decimal aliases, and row and decoded-body digests. The stock rescaler appears as an exclusive range end in earlier code fences and as a dependency in the newer MakerNote replay. E2232 documents the three point constructor calls and explicitly reserves grade for the enclosing `0x63d98314` and the separate orientation owner. The [E2584](2584-avcam-oneshot-exif-three-record-types-and-wrapper-returns.md) candidates `0x63b05892`, `0x63b08c3c` and `0x63b0a084` have their own manual bookings. The proposed delta is −2 UNMAPPED and +2 SPEC_READY, with zero grade for any enclosing or neighboring function, and zero movement for tags. [E1952](1952-avcam-metering-fallback-records.md) · [E2232](2232-avcam-aed-orientation-bins-and-typed-region-copy.md) · [E2441](2441-avcam-typed-focus-frame-copies-and-axis-constraints.md) · [E1857](1857-avcam-fc-exif-face-halfword-writers.md) · [E1872](1872-avcam-fc-exif-face-score-returns.md)

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in makernote_numeric_helpers; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `makernote_numeric_helpers.py` | `3e60ad861e08fd31922082b0d01c2c4e5634015a890120fc7f6068eaf2a71597` |

## makernote_numeric_helpers.py

```python
"""Verify original photographic u16 rescaling and a nested typed float copy."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
SCALE, POINT, COPY = 0x63d98080,0x63b00550,0x63d98314
STOCK_TYPE, TYPE_SLOT = 0x644fa560,0x645a4ab0
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
PRESERVED=(*REG[4:12],a.UC_ARM_REG_SP)
SRC,DST,CONFIG,STACK,RETURN=(0x22000000+i*4096 for i in range(5))
SP=STACK+0x800
MK=(0x63b004c8,0x63b0052a)
AE=(0x63d993ac,0x63d993c4)
ROWS=((SCALE,0x63d98082,196,0x63d98146),(POINT,0x63b00552,32,0x63b00568))
CODE=(MK,AE,(SCALE,0x63d9808c),(0x63d98092,0x63d980ac),(0x63d980b2,0x63d9813e),
      (POINT,0x63b00568),(COPY,0x63d98364),(0x63d98056,0x63d98080))
RESUME={0x63b004d6:SCALE,0x63d993b4:SCALE,0x63d9833a:POINT,0x63d98346:POINT,0x63d98354:POINT}
BL=((0x63b004d2,0x63b0045e,SCALE),(0x63d993b0,0x63d9935e,SCALE),
    (0x63d98336,COPY,POINT),(0x63d98342,COPY,POINT),(0x63d98350,COPY,POINT))
SAMPLES=((0,1,7,65535,0x91f0),(32768,4095,4096,4097,0xf00d),
         (15,16,17,65534,0), (0x1111,0x8001,0x1000,0xf001,0xffff))
FLOAT_WORDS=(0x00000000,0x80000000,0x00000001,0x80000001,0x3f800000,
             0xbf800000,0x7f7fffff,0xff7fffff,0x3fc00000,0x42290000)


def oracle(source_mode,target_mode,values):
    return tuple(((v<<source_mode)//(1<<target_mode))&65535 for v in values[:4])+values[4:]


def write_record(buffer,at,source_mode,values):
    pack_into("<II5H",buffer,at,source_mode,0x80010000,*values)


def word(image,address):
    return unpack_from("<I",image,address-BASE)[0]


class Replay:
    def __init__(self,image,observe):
        self.observe=observe
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        size=(len(image)+4095)&-4096
        vm.mem_map(BASE,size,u.UC_PROT_READ)
        vm.mem_write(BASE,image)
        for page in {p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}:
            vm.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        for page in (SRC,CONFIG):
            vm.mem_map(page,4096,u.UC_PROT_READ)
        for page in (DST,STACK):
            vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
        vm.reg_write(a.UC_ARM_REG_C1_C0_2,0xf00000)
        vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
        self.coverage={row[0]:set() for row in ROWS}
        if observe:
            vm.hook_add(u.UC_HOOK_CODE,self.code)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.write)

    def code(self,vm,pc,width,_):
        assert any(lo<=pc<pc+width<=hi for lo,hi in CODE),hex(pc)
        for entry,key,size,end in ROWS:
            if entry<=pc<end:
                self.coverage[entry].add(pc)
        if pc in (SCALE,POINT):
            self.calls.append((pc,vm.reg_read(REG[0]),vm.reg_read(REG[1])))
            self.child=(pc,tuple(vm.reg_read(r) for r in PRESERVED))
        if pc in RESUME:
            assert self.child==(RESUME[pc],tuple(vm.reg_read(r) for r in PRESERVED))
            self.returns.append(RESUME[pc])
            if RESUME[pc]==SCALE:
                assert vm.reg_read(REG[0])==1

    def write(self,vm,access,addr,size,value,_):
        if SP-48<=addr<addr+size<=SP:
            return
        assert (addr,size) in self.allowed,(hex(addr),size)
        self.stores.append((addr,size,value&((1<<(8*size))-1)))

    def run(self,window,inputs,registers,expected,calls,writes):
        vm=self.vm
        for address,blob in inputs.items():
            vm.mem_write(address,bytes(blob))
        for i,r in enumerate(REG):
            vm.reg_write(r,registers.get(i,0x25860000+i))
        vm.reg_write(a.UC_ARM_REG_CPSR,0x33)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        vm.reg_write(a.UC_ARM_REG_FPSCR,0)
        self.calls,self.returns,self.stores=[],[],[]
        self.child=None
        self.allowed={(addr,size) for addr,size,_ in writes}
        begin,end=window
        vm.emu_start(begin|1,end,count=1000)
        assert vm.reg_read(a.UC_ARM_REG_PC)==end and vm.reg_read(a.UC_ARM_REG_SP)==SP
        for address,blob in expected.items():
            actual=vm.mem_read(address,len(blob))
            if address==STACK:
                at=SP-STACK
                assert actual[:at-48]==blob[:at-48] and actual[at:]==blob[at:]
            else:
                assert actual==blob,(hex(address),[(i,a,b) for i,(a,b) in enumerate(zip(actual,blob)) if a!=b][:12])
        if self.observe:
            assert self.calls==calls and self.returns==[row[0] for row in calls]
            assert self.stores==writes,(self.stores,writes)
        return tuple(vm.reg_read(r) for r in REG),sha256(expected[DST]).hexdigest()


def scaled(replay,window,source_mode,target_mode,values,slot):
    stack=bytearray([0x54])*4096
    dest=bytearray([0xa5])*4096
    cfg=bytearray([0x69])*4096
    at=SP-STACK+slot*28
    ptr=STACK+at
    write_record(stack,at,source_mode,values)
    pack_into("<I",cfg,8,target_mode)
    words=oracle(source_mode,target_mode,values)
    final_stack,final_dest=stack.copy(),dest.copy()
    pack_into("<I",final_stack,at,target_mode)
    pack_into("<4H",final_stack,at+8,*words[:4])
    writes=[(ptr,4,target_mode),*((ptr+8+2*i,2,v) for i,v in enumerate(words[:4]))]
    if window==MK:
        assert target_mode==0
        offset=0x1b6+slot*10
        pack_into("<5H",final_dest,offset,*words)
        writes.extend((DST+i,1,final_dest[i]) for i in range(offset,offset+10))
        registers={5:DST,6:slot}
    else:
        assert slot==0
        pack_into("<I",final_dest,0,target_mode)
        writes.append((DST,4,target_mode))
        registers={4:DST,5:CONFIG}
    ended,digest=replay.run(window,{STACK:stack,DST:dest,CONFIG:cfg},registers,
                           {STACK:final_stack,DST:final_dest,CONFIG:cfg},
                           [(SCALE,ptr,target_mode)],writes)
    if window==AE:
        assert ended[0]==1 and ended[2]==1<<target_mode
    else:
        assert ended[6]==slot+1
    return words,digest


def point_copy(replay,seed):
    source=bytearray((seed*61+i*29)&255 for i in range(4096))
    dest=bytearray((seed*19+i*7)&255 for i in range(4096))
    stack=bytes([0x54])*4096
    shift=4*(seed%4)
    pack_into("<II",source,shift,0x80000000+seed,FLOAT_WORDS[seed%len(FLOAT_WORDS)])
    write_record(source,shift+8,seed%5,SAMPLES[seed%len(SAMPLES)])
    for i,offset in enumerate((0x48,0x4c,0x50)):
        pack_into("<I",source,shift+offset,FLOAT_WORDS[(seed+i)%len(FLOAT_WORDS)])
    for i,offset in enumerate((0x24,0x30,0x3c)):
        fields=(FLOAT_WORDS[(seed+3*i)%len(FLOAT_WORDS)],FLOAT_WORDS[(seed+7*i+1)%len(FLOAT_WORDS)])
        pack_into("<III",source,shift+offset,STOCK_TYPE,*fields)
    expected=dest.copy()
    # The source record's nested short copy has alignment holes at +27 and +33..35.
    expected[shift:shift+27]=source[shift:shift+27]
    expected[shift+28:shift+33]=source[shift+28:shift+33]
    expected[shift+0x48:shift+0x54]=source[shift+0x48:shift+0x54]
    head=((0,4),(4,4),(8,4),(12,4),*((off,2) for off in (16,18,20,22,24)),
          (26,1),(28,4),(32,1))
    writes=[(DST+shift+off,width,int.from_bytes(expected[shift+off:shift+off+width],"little"))
            for off,width in head]
    calls=[]
    for offset in (0x24,0x30,0x3c):
        at=shift+offset
        expected[at:at+12]=source[at:at+12]
        calls.append((POINT,DST+at,SRC+at))
        writes.extend((DST+at+i,4,unpack_from("<I",expected,at+i)[0]) for i in (0,4,8))
    writes.extend((DST+shift+i,4,unpack_from("<I",expected,shift+i)[0]) for i in (0x48,0x4c,0x50))
    regs,digest=replay.run((COPY,RETURN),{SRC:source,DST:dest,STACK:stack},{0:DST+shift,1:SRC+shift},
                          {SRC:source,DST:expected,STACK:stack},calls,writes)
    assert regs[0]==DST+shift and regs[4:12]==tuple(0x25860000+i for i in range(4,12))
    return digest


def audit(image,index):
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    rows={}
    assert word(image,TYPE_SLOT)+8==STOCK_TYPE
    assert (word(image,0x63b00568)+0x63b00558+word(image,0x63b0056c))&0xffffffff==TYPE_SLOT
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        for entry,key,size,end in ROWS:
            assert db.execute("select va,size,region,origins from function where va between ? and ?",(entry,key|1)).fetchall()==[(key,size,"code","prologue")]
            body=image[entry-BASE:end-BASE]
            blob=image[key-BASE:key-BASE+size]
            assert image.count(body)==image.count(blob)==1
            rows[hex(key)]={"entry":hex(entry),"index_size":size,
                            "row_sha256":sha256(blob).hexdigest(),"body_sha256":sha256(body).hexdigest()}
        for site,caller,target in BL:
            op,=md.disasm(image[site-BASE:site-BASE+4],site)
            assert op.mnemonic=="bl" and op.op_str==f"#{target:#x}"
            assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",(site,)).fetchall()==[(caller,target,"bl")]
    return rows


def verify(image,index):
    assert __debug__ and len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(index)
    rows=audit(image,index)
    observed,control=(Replay(image,observe) for observe in (True,False))
    digest=sha256()
    counts=Counter()
    for window,slot,target in ((MK,0,0),(MK,1,0),(MK,2,0),*((AE,0,j) for j in range(5))):
        for source,values in product(range(5),SAMPLES):
            fixture=(window,source,target,values,slot)
            result=scaled(observed,*fixture)
            assert scaled(control,*fixture)==result
            digest.update(repr((fixture,result)).encode()+b"\n")
            counts.update(scale_returns=1,hook_free_windows=1)
            counts["history_windows" if window==MK else "metering_windows"]+=1
    for seed in range(32):
        result=point_copy(observed,seed)
        assert point_copy(control,seed)==result
        digest.update(repr((seed,result)).encode()+b"\n")
        counts.update(typed_caller_returns=1,point_returns=3,hook_free_windows=1)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    spans={SCALE:((SCALE,0x63d9808c),(0x63d98092,0x63d980ac),(0x63d980b2,0x63d9813e)),
           POINT:((POINT,0x63b00568),)}
    for entry,key,_,_ in ROWS:
        wanted={i.address for lo,hi in spans[entry] for i in md.disasm(image[lo-BASE:hi-BASE],lo)}
        assert observed.coverage[entry]==wanted,list(map(hex,sorted(wanted-observed.coverage[entry])))
        rows[hex(key)]["ordinary_starts"]=len(wanted)
    return dict(image=IMAGE_SHA256,index=logical,rows=rows,counts=dict(counts),case_sha256=digest.hexdigest())


if __name__=="__main__":
    image_path,index_path=sys.argv[1:]
    print(json.dumps(verify(Path(image_path).read_bytes(),index_path),indent=2,sort_keys=True))
```
