# E2591 — Metering region preset descriptors and size pairs

Two previously graded metering writers receive the descriptors built by the RegionProvider initializer and a stock Config accessor. The verifier constructs the original Config and SearchRegionResolver before the trials. It verifies the stock RTTI and address points for these objects and the related RegionProvider.

| Exact key | Existing grade | New original caller evidence |
| --- | --- | --- |
| `0x63d98cfc` (22 bytes) | [E1966](1966-avcam-leaf-function-contracts-pilot.md) SPEC_READY | Six real BLs in RegionProvider initialization at `0x63b01cb8` construct consecutive 12-byte records. The verifier starts the initializer and runs through the continuation after its last packer call at `0x63b01d4e`. |
| `0x63d98a84` (16 indexed bytes, 12 native bytes) | E1966 SPEC_READY | The stock Config slot at `0x64501f90` selects native entry `0x63d98a90`, which reads a configuration pair and byte and calls the writer at `0x63d98aa6`. The unmodified accessor returns through its native epilogue. |

The RegionProvider packer writes four little-endian halfwords and a complete 32-bit word. The six native configuration tuples are `(64,64,1,1,4)`, `(96,96,1,1,3)`, `(64,64,3,1,3)`, `(64,64,4,3,2)`, `(64,64,9,7,1)`, and `(64,64,19,14,0)`. Direct width controls confirm truncation in all four halfword lanes when high register bits are present, including signed-halfword boundary and maximum unsigned values. The last word retains all bits. The ordered stores first publish offset 4 and then offsets 0, 2, 6 and 8.

The five-byte writer stores two little-endian halfwords at offsets 0 and 2, then one byte at offset 4. The parent chooses the halfwords at Config `+0x18+12×index` and `+0x1a+12×index`, and the byte at `+0x7e`. [E2590](2590-avcam-metering-configuration-installation-and-preset-rectangles.md)'s native 184-byte installer first copies the staged valid configuration into place. The tests use six ordinary index positions, distinct dimension pairs, and byte values across the signed boundary. The oracle checks every byte of the guarded destination and preservation of the installed source.

Each extraction yields 18 actor-backed packer returns, 18 direct packing controls and 90 stock-table pair returns in both observed and completely hook-free profiles. Both output receipts match byte for byte with SHA-256 `535caa564d0128688568832620e509baf47fc396a0b6d5b7519174e0e3799ed4`. No grade is proposed. The closest containment rows `0x63d9afe4` and `0x63d9b050` already hold automatic SPEC_READY at both pins. The frame and binary32 dimension scale `0x63d9af08` and `0x63d9aee2` already hold [E1952](1952-avcam-metering-fallback-records.md) SPEC_READY. The separate distance result is [E2592](2592-avcam-metering-history-update-and-calibrated-distance.md) scope.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in metering_descriptors; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `metering_descriptors.py` | `535caa564d0128688568832620e509baf47fc396a0b6d5b7519174e0e3799ed4` |

## metering_descriptors.py

```python
"""Verify two ordinary stock metering size and field writers."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
CONFIG, CTABLE, RTABLE = 0x64166f50, 0x64501f48, 0x64502298
ACTOR, STACK, OUT, SRC, RET = (0x22000000+i*0x10000 for i in range(5))
SP, SUB, RESOLVER=STACK+0xa00,ACTOR+0x18,ACTOR+0x3374
PACKER, PAIR = 0x63d98cfc, 0x63d98a84
INSTALL, ACCESS = 0x63d9889e, 0x63d98a90
ENTRY=0x63b01cb8
ACTOR_STOP=0x63b01d4e
PACK_CALLS=(0x63b01ce4,0x63b01cf6,0x63b01d08,0x63b01d1c,0x63b01d30,0x63b01d4a)
PACK_ARGS=((64,64,1,1,4),(96,96,1,1,3),(64,64,3,1,3),
           (64,64,4,3,2),(64,64,9,7,1),(64,64,19,14,0))
PACK_STORES={0x63d98d04:(4,2,3),0x63d98d08:(0,2,1),0x63d98d0a:(2,2,2),
             0x63d98d0c:(6,2,5),0x63d98d0e:(8,4,3)}
PAIR_STORES={0x63d98a88:(0,2,1),0x63d98a8a:(2,2,2),0x63d98a8c:(4,1,3)}
FENCES=((0x63b01aa4,0x63b01b0c),(0x63b01c68,0x63b01c76),(ENTRY,ACTOR_STOP),
        (0x63b02152,0x63b02162),(0x63b02166,0x63b02176),(0x63b03e7c,0x63b03eb8),
        (0x63d98a68,0x63d98abe),(PACKER,0x63d98d12),(INSTALL,0x63d988aa),
        (0x63ab877c,0x63ab889c),(0x63ab8098,0x63ab82e0))
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
SAVED=tuple(0x60814300+i for i in range(8))

class Replay:
    def __init__(self,image,traced):
        self.vm=c=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.traced=traced
        self.seen=set()
        self.calls=[]
        self.stores=[]
        c.mem_map(BASE,(len(image)+4095)&-4096,u.UC_PROT_READ)
        c.mem_write(BASE,image)
        for page in {x for lo,hi in FENCES for x in range(lo&-4096,(hi+4095)&-4096,4096)}:
            c.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        c.mem_protect(CONFIG&-4096,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for page,size in ((ACTOR,0x4000),(STACK,4096),(OUT,4096),(SRC,4096)):
            c.mem_map(page,size,u.UC_PROT_READ|u.UC_PROT_WRITE)
        if traced:
            c.hook_add(u.UC_HOOK_CODE,self.observe)
        self.run(0x63b01afc,0x63b01b0c)
        c.reg_write(REG[4],ACTOR)
        self.run(0x63b02152,0x63b02162)
        self.run(0x63b02166,0x63b02176)
        assert self.word(ACTOR+0x14)==CONFIG and self.word(CONFIG)==CTABLE
        assert self.word(RESOLVER)==RTABLE and self.word(RESOLVER+4)==CONFIG

    def observe(self,c,pc,width,_):
        assert any(lo<=pc and pc+width<=hi for lo,hi in FENCES),hex(pc)
        if PACKER<=pc<PACKER+22 or PAIR<=pc<PAIR+12:
            self.seen.add(pc)
        get=lambda j:c.reg_read(REG[j])
        if pc in (PACKER,PAIR):
            sp=c.reg_read(a.UC_ARM_REG_SP)
            self.calls.append((pc,*(get(j) for j in range(4)),self.word(sp),self.word(sp+4),
                               c.reg_read(a.UC_ARM_REG_LR)&~1))
        if pc in PACK_STORES or pc in PAIR_STORES:
            off,width,src=(PACK_STORES if pc in PACK_STORES else PAIR_STORES)[pc]
            self.stores.append((get(0)+off,width,get(src)&((1<<(8*width))-1)))

    def word(self,addr):
        return unpack_from("<I",self.vm.mem_read(addr,4))[0]

    def run(self,start,stop,regs=(),stack=()):
        c=self.vm
        c.reg_write(a.UC_ARM_REG_SP,SP)
        c.reg_write(a.UC_ARM_REG_LR,RET|1)
        for i,k in enumerate(regs):
            c.reg_write(REG[i],k)
        if stack:
            c.mem_write(SP,pack(f"<{len(stack)}I",*stack))
        c.emu_start(start|1,stop,count=3000)
        assert c.reg_read(a.UC_ARM_REG_PC)==stop,(hex(start),hex(c.reg_read(a.UC_ARM_REG_PC)))
        return c.reg_read(REG[0])

    def reset_observation(self):
        self.calls.clear()
        self.stores.clear()
        for reg,value in zip(REG[4:12],SAVED):
            self.vm.reg_write(reg,value)

    def verify_abi(self):
        assert self.vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(self.vm.reg_read(x) for x in REG[4:12])==SAVED

    @staticmethod
    def encoded(values):
        return pack("<HHHHI",*(x&65535 for x in values[:4]),values[4])

    def actor_calls(self,fill):
        c=self.vm
        c.mem_write(SUB,bytes([fill])*0x58)
        self.reset_observation()
        self.run(ENTRY,ACTOR_STOP,(SUB,CONFIG))
        assert self.word(SUB)==0x645021b0 and self.word(SUB+4)==CONFIG
        got=bytes(c.mem_read(SUB+8,0x50))
        expected=b"".join(map(self.encoded,PACK_ARGS))+bytes([fill])*8
        assert got==expected
        if self.traced:
            assert self.calls==[(PACKER,SUB+8+12*i,*args,pc+4)
                                for i,(args,pc) in enumerate(zip(PACK_ARGS,PACK_CALLS))]
            assert self.stores==[(SUB+8+12*i+off,width,args[j])
                                 for i,args in enumerate(PACK_ARGS)
                                 for off,width,j in ((4,2,2),(0,2,0),(2,2,1),(6,2,3),(8,4,4))]
        return got

    def packing_widths(self,values,fill):
        c=self.vm
        c.mem_write(OUT,bytes([fill])*4096)
        self.reset_observation()
        assert self.run(PACKER,RET,(OUT+8,*values[:3]),values[3:])==OUT+8
        self.verify_abi()
        pure=self.encoded(values)
        assert c.mem_read(OUT,4096)==bytes([fill])*8+pure+bytes([fill])*(4096-20)
        if self.traced:
            assert self.calls==[(PACKER,OUT+8,*values,RET)]
            assert self.stores==[(OUT+8+off,width,values[index]&((1<<(8*width))-1))
                                 for off,width,index in ((4,2,2),(0,2,0),(2,2,1),(6,2,3),(8,4,4))]
        return pure

    def installed_pair(self,index,rows,tag,fill):
        c=self.vm
        payload=bytearray([0x42])*184
        payload[0x7e-8]=tag
        for i,(w,h) in enumerate(rows):
            pack_into("<HH",payload,0x18+12*i-8,w,h)
        c.mem_write(SRC,bytes(payload))
        assert self.word(CTABLE+8)==INSTALL|1
        assert self.run(INSTALL,RET,(CONFIG,SRC))==CONFIG+8
        assert c.mem_read(CONFIG+8,len(payload))==payload
        c.mem_write(OUT,bytes([fill])*4096)
        self.reset_observation()
        method=self.word(CTABLE+0x48)
        assert method==ACCESS|1
        assert self.run(method&~1,RET,(OUT+8,CONFIG,index))==OUT+8
        self.verify_abi()
        w,h=rows[index]
        output=pack("<HHB",w,h,tag)
        assert c.mem_read(OUT,4096)==bytes([fill])*8+output+bytes([fill])*(4096-13)
        assert c.mem_read(CONFIG+8,len(payload))==payload and c.mem_read(SRC,len(payload))==payload
        if self.traced:
            (call,)=self.calls
            assert call[:5]==(PAIR,OUT+8,w,h,tag) and call[-1]==0x63d98aaa
            assert self.stores==[(OUT+8,2,w),(OUT+10,2,h),(OUT+12,1,tag)]
        return output

def main():
    if not __debug__:
        raise RuntimeError("Enable assertions for the replay checks")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    def word(address):
        return unpack_from("<I",image,address-BASE)[0]
    for point,name in ((CTABLE,b"N6Camera2FC3aed6ConfigE"),(0x645021b0,b"N6Camera2FC3aed14RegionProviderE"),
                       (RTABLE,b"N6Camera2FC3aed20SearchRegionResolverE")):
        name_ptr=word(word(point-4)+4)
        assert image[name_ptr-BASE:name_ptr-BASE+len(name)+1]==name+b"\0"
    with sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+'?mode=ro',uri=True) as db:
        for key,size,start in ((PACKER,22,PACKER),(PAIR,16,PAIR)):
            assert db.execute('select * from function where va=?',(key,)).fetchall()==[(key,size,"code","prologue")]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(PACKER,)).fetchall()==[(x,ENTRY) for x in PACK_CALLS]
        assert db.execute('select site_va,caller_va from call_edge where callee_va=?',(PAIR,)).fetchall()==[(0x63d98aa6,0x63d98a94)]
    modes={}
    for traced in (True,False):
        test=Replay(image,traced)
        results=Counter()
        digest=sha256()
        for fill in (0x21,0xaa,0xfe):
            digest.update(test.actor_calls(fill))
            results["original_actor_pack_calls"]+=6
            fields=((0,0,3,7,0),(1,65535,3,7,1),(32767,32768,3,7,0x80000000),
                    (65535,1,3,7,0xffffffff),(96,64,3,7,0xfedcba98),
                    (0xa5a50001,0x5a5a0040,0x01000003,0xffff0007,0x89abcdef))
            for values in fields:
                digest.update(test.packing_widths(values,fill))
                results["packing_width_controls"]+=1
            for tag in (0,1,127,128,255):
                rows=((1,65535),(32767,32768),(65535,1),(17,63),(64,96),(65535,65535))
                for index in range(len(rows)):
                    digest.update(test.installed_pair(index,rows,tag,fill))
                    results["native_pair_calls"]+=1
        if traced:
            md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
            decoded={x.address for lo,hi in ((PACKER,PACKER+22),(PAIR,PAIR+12))
                     for x in md.disasm(image[lo-BASE:hi-BASE],lo)}
            assert test.seen==decoded
        modes["traced" if traced else "hook_free"]=dict(counts=results,digest=digest.hexdigest())
    assert modes["traced"]==modes["hook_free"]
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,**modes),indent=2,sort_keys=True))

if __name__=="__main__":
    main()
```
