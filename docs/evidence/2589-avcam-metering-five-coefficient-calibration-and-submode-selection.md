# E2589 — Metering calibration selection and the five binary32 coefficients

[E2588](2588-avcam-metering-resolver-construction-and-rectangle-override.md) established the configuration object used by the stock metering resolver. A second method on the resolver uses that configuration to choose five numerical coefficients. This replay constructs the original receiver and invokes resolver slot `+0x0c` at `0x63d9b1e8`. Mode 3 uses an original tail branch from `0x63d9b34c` into `0x63d9b086`. Its submode is a 32-bit configuration field. The harness calls the table slot with a private return sentinel. On mode 3 the inner method returns through the original tail call to the same sentinel.

## Coefficient selection

The stock configuration getters read six groups of five unsigned halfwords from the bank at `0x6443a01e`. A value in 1–1920 becomes an exactly representable binary32 integer in its output lane. A zero value or any unsigned value above 1920 selects that getter's own fallback. The largest fallback is 2048. Each of the thirty getter inputs was tested at 0, 1, 1919, 1920, 1921, 32768 and 65535. Mixed nonrepeating inputs also distinguish the physical bank positions. The fixture supplies these calibration halfwords on the ordinary stock relocation and checks the stock getter order through the numerical values passed to the conversion routine.

| Mode | Submode | First halfword offset in bank | Fallback values in output order |
| --- | --- | --- | --- |
| 11 | Any | +0x3a | 640, 320, 160, 80, 40 |
| 1 | Any | +0x44 | 400, 200, 100, 50, 25 |
| 3 | 2 | +0x4e | 128, 256, 512, 1024, 2048 |
| 3 or 5 | 1 for mode 3, any for mode 5 | +0x58 | 128, 256, 512, 1024, 2048 |
| 3 | 0 | +0x62 | 128, 256, 512, 1024, 2048 |
| 12 | Any | +0x6c | 200, 100, 50, 25, 12 |

For an unrecognized mode-3 submode the method preserves all five existing output words. The default route for other modes sets lanes 0, 1, 3 and 4 to binary32 unity and preserves lane 2. Because all valid calibrated integers and fallbacks are exactly representable, an independently packed binary32 record suffices to check their final bytes. The verifier also checks the residual return word, output bounds, original receiver pointers, stack pointer and callee-saved registers.

## Observations and credit

Per extraction there were 1,020 complete returns in the observed guest and 1,020 in the separate hook-free guest. Of the 1,020 observed returns, 270 produced five values, 720 used the four-lane unity path and 30 preserved all five words. Sixty reached the original mode-3 tail branch. The observed executions covered all 118 local instruction starts of the inner selector and all 154 of the outer method. The outer twelve-entry jump table is data and is excluded from that count. Both extraction paths of the stock ILCE-6400 v2.00 build produce identical receipts.

The two corrected S9R rows are `0x63d9b086` (354 bytes) and `0x63d9b1e8` (486 bytes). [E7034](7034-avcam-linked-scale-engine-v4-and-spec-ready.md) gives each a DECOMPILED grade at upstream `3f861ca7` and prior topic `ccc22625`. Both advance to SPEC_READY for selection from the constructed configuration and a valid disjoint output. The thirty getters and the conversion routine receive no additional credit. The stock getter binding is verified. Physical calibration and the downstream photographic use of the five values remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in metering_coefficients; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `metering_coefficients.py` | `4d51934a1a508409d9035d2048ab1b2f8ec5d8cadfea7ccf1a4bd4b4494a3c0e` |

## metering_coefficients.py

```python
"""Verify the paired stock metering coefficient selectors through native returns."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack,unpack_from
import json
import sqlite3
import sys
import unicorn as u
from unicorn import arm_const as a
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
CONFIG, CTABLE, RTABLE = 0x64166f50, 0x64501f48, 0x64502298
BANK, BANK_SLOT = 0x6443a01e, 0x645a53b0
ACTOR, STACK, OUT, RET = (0x22000000+i*0x10000 for i in range(4))
SP, RESOLVER, DESC = STACK+0xa00, ACTOR+0x3374, CONFIG+0x84
INNER, METHOD, TAIL, GET, CONVERT = 0x63d9b086, 0x63d9b1e8, 0x63d9b34c, 0x63d98932, 0x63d9898e
LOCAL=((INNER,METHOD),(METHOD,0x63d9b206),(0x63d9b21e,0x63d9b3ce))
SETUP=((0x63b01afc,0x63b01b0c),(0x63b01aa4,0x63b01afc),(0x63b02152,0x63b02162),
       (0x63b02166,0x63b02176),(0x63ab877c,0x63ab889c),(0x63d98a68,0x63d98abe),(0x63b03e7c,0x63b03eb8))
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))
SAVED=tuple(0x61543200+i for i in range(8))
GETTERS=(
    (0x63b01834,0x63b0185c,640), (0x63b01800,0x63b01828,320), (0x63b017cc,0x63b017f4,160),
    (0x63b01794,0x63b017be,80), (0x63b0175c,0x63b01786,40), (0x63b01724,0x63b0174e,400),
    (0x63b016ec,0x63b01716,200), (0x63b016b4,0x63b016de,100), (0x63b0167c,0x63b016a6,50),
    (0x63b01648,0x63b01672,25), (0x63b01610,0x63b0163a,128), (0x63b015d8,0x63b01602,256),
    (0x63b015a0,0x63b015ca,512), (0x63b01568,0x63b01592,1024), (0x63b01530,0x63b0155a,2048),
    (0x63b014f8,0x63b01522,128), (0x63b014c0,0x63b014ea,256), (0x63b01488,0x63b014b2,512),
    (0x63b01450,0x63b0147a,1024), (0x63b01418,0x63b01442,2048), (0x63b013e0,0x63b0140a,128),
    (0x63b013a8,0x63b013d2,256), (0x63b01370,0x63b0139a,512), (0x63b01338,0x63b01362,1024),
    (0x63b01300,0x63b0132a,2048), (0x63b012c8,0x63b012f2,200), (0x63b01290,0x63b012ba,100),
    (0x63b01258,0x63b01282,50), (0x63b01224,0x63b0124e,25), (0x63b011f0,0x63b0121a,12),
)
BANK_INDEX=tuple((*range(10),*range(20,25),*range(15,20),*range(10,15),*range(25,30)))
MODE_GROUPS={1:5,5:15,11:0,12:25}
CHILD_GROUPS={0:10,1:15,2:20}
DISPATCH=(0x63d9b280,0x63d9b3c0,0x63d9b344,0x63d9b3c0,0x63d9b2e2,0x63d9b3c0,
          0x63d9b3c0,0x63d9b3c0,0x63d9b3c0,0x63d9b3c0,0x63d9b21e,0x63d9b350)
FENCES=LOCAL+SETUP+((GET,GET+4),(CONVERT,0x63d989b0))+tuple((x,y) for x,y,_ in GETTERS)
ENTRY_EVENTS={METHOD,INNER,TAIL,GET,*[x for x,y,z in GETTERS]}
VSTRS={0x63d9b0c0:0,0x63d9b0d6:4,0x63d9b0ec:8,0x63d9b102:12,
       0x63d9b122:0,0x63d9b138:4,0x63d9b14e:8,0x63d9b164:12,0x63d9b172:16,
       0x63d9b192:0,0x63d9b1a8:4,0x63d9b1be:8,0x63d9b1d4:12,0x63d9b1e2:16,
       0x63d9b238:0,0x63d9b24e:4,0x63d9b264:8,0x63d9b27a:12,
       0x63d9b29a:0,0x63d9b2b0:4,0x63d9b2c6:8,0x63d9b2dc:12,
       0x63d9b2fc:0,0x63d9b312:4,0x63d9b328:8,0x63d9b33e:12,
       0x63d9b36a:0,0x63d9b380:4,0x63d9b396:8,0x63d9b3ac:12,0x63d9b3ba:16,
       0x63d9b3c4:0,0x63d9b3c6:4,0x63d9b3c8:12,0x63d9b3ca:16}

class Replay:
    def __init__(self,image,traced):
        self.seen=set()
        self.events=[]
        self.stores=[]
        self.conversions=[]
        self.traced=traced
        self.vm=cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        cpu.mem_map(BASE,(len(image)+4095)&-4096,u.UC_PROT_READ)
        cpu.mem_write(BASE,image)
        for page in {x for lo,hi in FENCES for x in range(lo&-4096,(hi+4095)&-4096,4096)}:
            cpu.mem_protect(page,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
        cpu.mem_protect(CONFIG&-4096,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
        for page,size in ((ACTOR,0x4000),(STACK,4096),(OUT,4096)):
            cpu.mem_map(page,size,u.UC_PROT_READ|u.UC_PROT_WRITE)
        cpu.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
        if traced:
            cpu.hook_add(u.UC_HOOK_CODE,self.observe)
        self.run(0x63b01afc,0x63b01b0c)
        cpu.mem_protect(CONFIG&-4096,8192,u.UC_PROT_READ)
        assert self.word(CONFIG)==CTABLE and bytes(cpu.mem_read(DESC,14))==bytes(14)
        cpu.reg_write(REG[4],ACTOR)
        self.run(0x63b02152,0x63b02162)
        self.run(0x63b02166,0x63b02176)
        assert self.word(ACTOR+0x14)==CONFIG
        assert self.word(RESOLVER)==RTABLE and self.word(RESOLVER+4)==CONFIG
        assert self.word(RTABLE+12)==METHOD|1
        self.dispatch=self.word(RTABLE+12)&~1

    def observe(self,cpu,pc,width,_):
        assert any(lo<=pc and pc+width<=hi for lo,hi in FENCES),hex(pc)
        if any(lo<=pc<hi for lo,hi in LOCAL):
            self.seen.add(pc)
        if pc in ENTRY_EVENTS:
            self.events.append((pc,cpu.reg_read(REG[0]),cpu.reg_read(REG[1])))
        if pc==CONVERT:
            self.conversions.append(tuple(cpu.reg_read(x) for x in (REG[0],REG[1],a.UC_ARM_REG_S0,a.UC_ARM_REG_S1)))
        if pc in VSTRS:
            self.stores.append(cpu.reg_read(REG[5])+VSTRS[pc])

    def word(self,address):
        return unpack_from("<I",self.vm.mem_read(address,4))[0]

    def run(self,start,stop):
        cpu=self.vm
        cpu.reg_write(a.UC_ARM_REG_SP,SP)
        cpu.reg_write(a.UC_ARM_REG_LR,RET|1)
        cpu.reg_write(a.UC_ARM_REG_FPSCR,0)
        cpu.emu_start(start|1,stop,count=1500)
        assert cpu.reg_read(a.UC_ARM_REG_PC)==stop

    def case(self,mode,sub,values,prior):
        c=self.vm
        c.mem_write(OUT,prior)
        desc=pack("<IHHIH",mode,123,97,sub,4)
        src=pack("<30H",*values)
        c.mem_write(DESC,desc)
        c.mem_write(BANK+0x3a,src)
        out=OUT+8
        self.events.clear()
        self.stores.clear()
        self.conversions.clear()
        c.reg_write(REG[0],RESOLVER)
        c.reg_write(REG[1],out)
        for reg,value in zip(REG[4:12],SAVED):
            c.reg_write(reg,value)
        self.run(self.dispatch,RET)
        group=(CHILD_GROUPS if mode==3 else MODE_GROUPS).get(sub if mode==3 else mode)
        expected=bytearray(prior)
        ret=DESC
        indices=[] if group is None else list(range(group,group+5))
        if group is None and mode!=3:
            for lane in (0,1,3,4):
                expected[8+4*lane:12+4*lane]=pack("<f",1.)
        for lane,index in enumerate(indices):
            calibrated=values[BANK_INDEX[index]]
            ret=calibrated if 1<=calibrated<=1920 else GETTERS[index][2]
            expected[8+4*lane:12+4*lane]=pack("<f",float(ret))
        assert bytes(c.mem_read(OUT,len(prior)))==expected, (mode,sub,values,unpack_from("<5f",c.mem_read(OUT,len(prior)),8),unpack_from("<5f",expected,8))
        assert c.reg_read(REG[0])==ret
        assert c.reg_read(a.UC_ARM_REG_SP)==SP and tuple(c.reg_read(x) for x in REG[4:12])==SAVED
        assert bytes(c.mem_read(DESC,14))==desc
        assert bytes(c.mem_read(BANK+0x3a,60))==src
        assert self.word(RESOLVER)==RTABLE and self.word(RESOLVER+4)==CONFIG
        if self.traced:
            sequence=[METHOD,GET]+([TAIL,INNER,GET] if mode==3 else [])+[GETTERS[i][0] for i in indices]
            assert [pc for pc,_,_ in self.events]==sequence
            for pc,r0,r1 in self.events:
                assert r0==(RESOLVER if pc in (METHOD,TAIL,INNER) else CONFIG)
                if pc in (METHOD,TAIL,INNER):
                    assert r1==out
            assert self.conversions==[(values[BANK_INDEX[i]],1920,0x3f800000,
                                        unpack_from("<I",pack("<f",GETTERS[i][2]))[0]) for i in indices]
            lanes=(0,1,3,4) if group is None and mode!=3 else range(len(indices))
            assert self.stores==[out+4*j for j in lanes]
        return bytes(expected)

def main():
    if not __debug__:
        raise RuntimeError("Run with assertions enabled")
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==IMAGE_SHA256
    logical=verify_index(sys.argv[2])
    index=Path(sys.argv[2]).resolve()
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va in (?,?) order by va',(INNER,METHOD)).fetchall()==[(INNER,354),(METHOD,486)]
    w=lambda address:unpack_from("<I",image,address-BASE)[0]
    assert w(BANK_SLOT)==BANK
    assert [w(CTABLE+0xac+4*i) for i in range(30)]==[x|1 for x,y,z in GETTERS]
    assert w(CTABLE+0x148)==GET|1 and w(RTABLE+12)==METHOD|1
    assert tuple(0x63d9b206+2*i for i in unpack_from("<12H",image,0x63d9b206-BASE))==DISPATCH
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    inst,=md.disasm(image[TAIL-BASE:TAIL-BASE+4],TAIL)
    assert (inst.mnemonic,inst.op_str)==("b.w",f"#{INNER:#x}")
    trace,control=Replay(image,True),Replay(image,False)
    digest=sha256()
    counts=Counter()
    for mode in (*range(14),0xff,0x10003,0xffffffff):
        for sub in (0,1,2,3,0x10001,0xffffffff):
            bounds=(0,1,1919,1920,1921,0x8000,0xffff)
            for salt in range(len(bounds)+3):
                if salt<len(bounds):
                    values=(bounds[salt],)*30
                else:
                    values=tuple(bounds[(i+salt)%len(bounds)] if i%2 else (i*37+salt*191)%1920+1 for i in range(30))
                prior=bytes((salt+19*i)%256 for i in range(36))
                args=(mode,sub,values,prior)
                got=trace.case(*args)
                assert control.case(*args)==got
                digest.update(pack("<II30H",mode,sub,*values)+got)
                counts["cases"]+=1
                counts["inner"]+=mode==3
                counts["five_lanes"]+=mode in MODE_GROUPS or mode==3 and sub in CHILD_GROUPS
                counts["unity_lanes"]+=mode!=3 and mode not in MODE_GROUPS
                counts["preserve_all"]+=mode==3 and sub not in CHILD_GROUPS
    expected={i.address for lo,hi in LOCAL for i in md.disasm(image[lo-BASE:hi-BASE],lo)}
    assert trace.seen==expected,sorted(hex(v) for v in expected-trace.seen)
    print(json.dumps(dict(image=IMAGE_SHA256,index=logical,rows={hex(x):sha256(image[x-BASE:x-BASE+n]).hexdigest()
                     for x,n in ((INNER,354),(METHOD,486))},counts=counts,hook_free=counts["cases"],
                     local_instructions=[sum(lo<=pc<hi for pc in expected) for lo,hi in LOCAL],
                     output_digest=digest.hexdigest()),sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```
