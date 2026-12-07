# E2587 — Color-lane coefficient and signed calibration interpolation

The stock photographic wrapper enters at 0x63aec384, reads the staged preset byte at the stock calibration address, and runs its original BL at 0x63aec3ac. The wrapper returns through its native epilogue. Its coefficient publisher selects unity or dispatches paired lanes through 0x63d94b64. Real BL sites 0x63d94b72 and 0x63d94b80 select the unsigned and signed endpoint interpretations of the same lane function. Nonintegral interior positions reach the signed interpolator through BL 0x63d94b56. The named physical units of the staged halfwords at calibration +0x14c and +0x14e remain unspecified.

## Ordinary numerical contract

For presets 0–3 the selected table positions advance by twelve halfwords per preset. Preset 4 uses a separate unsigned endpoint array and a separate offset in the signed endpoint array. Native selector operations clamp the high byte of the input axis to 2–6 before indexing. An ordinary correction flag independently adds the differences of two calibrated halfwords to each unsigned endpoint. The oracle verifies both returned lane values before following their signed fixed-point composition and checking the two adjacent halfword stores.

The lane returns the first endpoint when the sign-extended input is below 0x200, or at exact lower integer bins. It calls the signed interpolator at fractional bins from 0x200 through 0x6ff. For sign-extended axes from 0x700 through 0x7fff it extrapolates from the last two knees. That route uses signed truncation toward zero for the final division by 256 after narrowing the numerator to a signed 32-bit word. Positive and negative endpoint fixtures exercise both outcomes of its pre-shift sign correction.

The shared signed interpolation uses signed 32-bit coordinates and endpoints, a signed 64-bit product, independent nearest rounding with half ties away from zero, and signed 32-bit saturation. With equal knots it returns the first endpoint. Direct fixtures additionally distinguish descending knots, both signs of exact half ties, and both saturation endpoints. The published numeric domain uses representable signed 64-bit intermediates.

## Fixed ownership

| Fixed S9R key | Size | Prior on 3f861ca7 and ccc22625 | Disposition |
| --- | ---: | --- | --- |
| 0x63d90b0a | 102 | UNMAPPED | Supports SPEC_READY for the signed interpolation contract. |
| 0x63d94ace | 150 | [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED | Supports SPEC_READY for lane calibration and both original endpoint routes. |
| 0x63d94bcc | 124 | E7020 DECOMPILED | Retain DECOMPILED. |

The historical audit checks both exact addresses and Thumb aliases. [E1834](1834-avcam-signed-color-rounding-and-matrix-composition.md) and seven later records mention 0x63d90b0a as an exclusive bound for a different mature helper. Neither of the other exact rows has an earlier manual booking. The existing E7020 0x63d94b64 and 0x63d94bac pair stages are already mature and contribute no new credit. The adjacent 0x63d9075e, 0x63d90852 and 0x63d908f8 coordinate history functions already carry [E2315](2315-avcam-paired-and-scalar-color-history-updates.md) or [E2388](2388-avcam-signed-color-history-weight-wrap.md) credit, and both nearby square-root rows carry [E7017](7017-avcam-linked-function-contracts-batch-1.md) credit.

The publisher's presets 0–4 and all four independent unity-gate bypasses return with the full modeled output. Ordinary preset 5 instead tail-calls the separate four-pair reducer at 0x63aec288. Its first unadmitted operation is the allocator call at 0x63d90622 within 0x63d905fc. The mode-five reducer is outside the tested scope. The four unvisited instructions in the publisher belong to the preset-five tail branch. This does not leave an ordinary lane branch open because the reducer invokes its underlying paired coefficient stage with presets 0, 1, 3 and 2, respectively.

## Paired receipts

Each stock extract passes 2,100 original wrapper returns and 119 standalone interpolation returns in each replay mode. The observed paths cover all 60 lane and all 32 interpolation instruction starts. The verifier checks the original call identities, bounded guest stores, ordered halfword publication, preserved registers, SP, input record, and destination and stack guards. Independent hook-free executions compare all numerical results and their SHA-256 summaries. Both receipts have SHA-256 81e2b9d1e6fea3b83d129ed84736d826eb199e77442d6307b04ebc0d3b147c2d.

## Axis signedness and high-bin width controls

The six directed cases per replay profile separately verify axes 0x7fff, 0x8000 and 0xffff with two endpoint calibrations. The stock lookup treats the axis high byte as unsigned, clamping all three cases to the final table row. The subsequent signed test on the original halfword admits 0x7fff to extrapolation and returns the first selected endpoint for 0x8000 and 0xffff. The fixture puts different sentinel values at the first row so selecting it in these cases would fail. Both paths replay from the original photographic wrapper through publication and native return.

At 0x7fff without correction, the unsigned endpoints 0 and 65,535 in opposite orders yield mathematical numerators 2,046,723,585 and −2,029,946,625. They fit signed 32-bit. With correction enabled, the original typed halfword additions produce endpoints 0 and 131,070. One positive extrapolation reaches 4,093,447,170 on these legal typed inputs. The physical calibration producer for these boundary values remains outside the scope.

| Endpoint order with correction | Mathematical numerator | Native signed low word | Native lane return | Published halfword |
| --- | ---: | ---: | ---: | ---: |
| 0 then 131,070 | 4,093,447,170 | −201,520,126 | −787,187 | 64,780 |
| 131,070 then 0 | −4,059,893,250 | 235,074,046 | 918,257 | 753 |

The trace asserts the signed low word at 0x63d94b3e and its signed division toward zero by 256. The oracle separately checks the original publication's fixed-point narrowing and halfword conversion. Each stock extract passes six traced and six hook-free returns. Both axis receipts have SHA-256 664ceb9a029f1e3ecc5676ace462ba4ead321effb3e4284991d975494f352334.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in color_lane_coefficient color_lane_axis_boundaries; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `color_lane_coefficient.py` | `81e2b9d1e6fea3b83d129ed84736d826eb199e77442d6307b04ebc0d3b147c2d` |
| `color_lane_axis_boundaries.py` | `664ceb9a029f1e3ecc5676ace462ba4ead321effb3e4284991d975494f352334` |

## color_lane_coefficient.py

```python
"""Replay paired color-calibration lanes and their stock signed interpolator."""
from collections import Counter
from hashlib import sha256
from itertools import product
from pathlib import Path
from struct import pack,pack_into,unpack_from
import json
import sqlite3
import sys
from capstone import Cs,CS_ARCH_ARM,CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as a
from index_identity import IMAGE_SHA256,verify_index

BASE=0x635c6000
OUTER=0x63aec384
OUTER_END=0x63aec3b8
PUBLISH=0x63d94bcc
PAIR=0x63d94b64
LANE=0x63d94ace
INTERP=0x63d90b0a
CODE=((OUTER,OUTER_END),(PUBLISH,0x63d94c0e),(PAIR,0x63d94bac),(LANE,PAIR),
      (INTERP,0x63d90b6c),(0x63d90aa4,INTERP),(0x63d94a3c,0x63d94abc),
      (0x63aec074,0x63aec0c6),(0x63aec138,0x63aec288),(0x63d115f8,0x63d11606),
      (0x63d8dcce,0x63d8dcd6),(0x63d8e18c,0x63d8e19a),(0x63d9023a,0x63d90262),
      (0x63ac30c0,0x63ac30fc),(0x63ac40c8,0x63ac40fe),
      (0x635d9b28,0x635da034),(0x63ac412c,0x63ac415e),(0x63ac4194,0x63ac4510))
SLOTS={0x645a3cb4:0x643349b8,0x645a5c48:0x64338060,
       0x645a53c8:0x644286a8,0x645aab0c:0x6442d508}
GATE,CONFIG,CORRECTION,TABLE=SLOTS.values()
STACK,OBJ,CAL,OUTPUT,RETURN=range(0x27000000,0x27005000,4096)
SP=STACK+0x800
REG=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(13))

def signed(value,bits):
    return (value+(1<<(bits-1)))%(1<<bits)-(1<<(bits-1))

def rounded_divide(n,d):
    q,r=divmod(abs(n),abs(d))
    return (-1 if (n<0)!=(d<0) else 1)*(q+(r*2>=abs(d)))

def interpolate(x,k0,k1,v0,v1):
    if k0==k1:
        return v0
    value=v0+rounded_divide(signed((x-k0)*(v1-v0),64),k1-k0)
    return max(-2**31,min(2**31-1,value))

def scale(v,w,shift):
    p=signed(v*w,32)
    return (p+(1 if p>=0 else -1)*(1<<(shift-1)))>>shift

def index_inputs(image_path,index_path):
    image=Path(image_path).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    for ptr,val in SLOTS.items():
        assert unpack_from("<I",image,ptr-BASE)==(val,)
    index=Path(index_path).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+"?mode=ro",uri=True) as db:
        for key,size in ((INTERP,102),(LANE,150),(PUBLISH,124)):
            assert db.execute("select size,region,origins from function where va=?",(key,)).fetchall()==[(size,"code","prologue")]
        for key,sites in ((INTERP,(0x63d94b56,)),(LANE,(0x63d94b72,0x63d94b80)),(PUBLISH,(0x63aec3ac,))):
            assert db.execute("select site_va from call_edge where callee_va=? order by site_va",(key,)).fetchall()==[(x,) for x in sites]
    return image,identity

class Replay:
    def __init__(self,image,traced):
        self.vm=vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
        self.traced=traced
        executable={p for lo,hi in CODE for p in range(lo&-4096,(hi+4095)&-4096,4096)}
        for p in executable|{x&-4096 for x in (*SLOTS,*SLOTS.values())}:
            vm.mem_map(p,4096,u.UC_PROT_READ|(u.UC_PROT_EXEC if p in executable else 0))
            vm.mem_write(p,image[p-BASE:p-BASE+4096])
        vm.mem_map(STACK,0x4000,u.UC_PROT_READ|u.UC_PROT_WRITE)
        self.starts=Counter()
        self.edges=Counter()
        if traced:
            vm.hook_add(u.UC_HOOK_CODE,self.observe)
            vm.hook_add(u.UC_HOOK_MEM_WRITE,self.store)
    def observe(self,vm,pc,width,data):
        assert any(lo<=pc and pc+width<=hi for lo,hi in CODE),hex(pc)
        self.starts[pc]+=1
        self.edges[self.last,pc]+=1
        self.last=pc
        if pc==0x63d94b3e:
            self.numerators.append(signed(vm.reg_read(REG[4]),32))
        if pc in (PUBLISH,PAIR,LANE,INTERP,0x63d94b5e):
            self.events.append((pc,*(vm.reg_read(reg) for reg in REG[:4])))
    def store(self,vm,kind,addr,size,value,data):
        assert SP-0x500<=addr<addr+size<=SP or (addr==SP+4 and size==4 and value==OBJ) or OUTPUT<=addr<addr+size<=OUTPUT+4,(hex(addr),size)
        if addr>=OUTPUT:
            self.writes.append((addr-OUTPUT,size,value&65535))
    def run(self,start,stop,args,extra=None):
        vm=self.vm
        saved=[0x56300000+i for i in range(13)]
        for i,v in args.items():
            saved[i]=v & 0xffffffff
        vm.mem_write(STACK,b"\xbd"*4096)
        vm.mem_write(OUTPUT,b"\x97"*4096)
        if extra is not None:
            vm.mem_write(SP,pack("<I",extra&0xffffffff))
        for reg,v in zip(REG,saved):
            vm.reg_write(reg,v)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
        self.last=0; self.events=[]; self.writes=[]; self.numerators=[]
        try:
            vm.emu_start(start|1,stop,count=20000)
        except u.UcError as error:
            raise RuntimeError(hex(vm.reg_read(a.UC_ARM_REG_PC))) from error
        assert vm.reg_read(a.UC_ARM_REG_PC)==stop,(hex(start),hex(vm.reg_read(a.UC_ARM_REG_PC)))
        assert vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert [vm.reg_read(r) for r in REG[4:12]]==saved[4:12]
        assert bytes(vm.mem_read(OUTPUT+4,4092))==b"\x97"*4092
        assert bytes(vm.mem_read(STACK,SP-0x500-STACK))==b"\xbd"*(SP-0x500-STACK)
        return signed(vm.reg_read(REG[0]),32)
    def scalar(self,values):
        x,k0,k1,v0,v1=values
        got=self.run(INTERP,RETURN,dict(enumerate(values[:4])),v1)
        assert got==interpolate(*values),(values,got,interpolate(*values))
        assert bytes(self.vm.mem_read(OUTPUT,4))==b"\x97"*4
        return got
    def pair(self,temp,hue,preset,gate,correction,salt,calibration_override=None):
        vm=self.vm
        table=bytearray(0x400)
        delta=bytearray(0x30)
        for i in range(0xc0):
            pack_into("<H",table,2*i,600+23*i+(salt%7)*7)
        for i in range(0x60,0xa0):
            pack_into("<h",table,2*i,(-1 if salt%2 else 1)*(80+11*(i-0x60)))
        for i in range(0x18):
            pack_into("<H",delta,2*i,1300+salt*13-17*i)
        if calibration_override is not None:
            ordinary,corrected=calibration_override
            for bank,updates in ((table,ordinary),(delta,corrected)):
                for index,value in updates.items():
                    pack_into("<H",bank,2*index,value)
        table[0]=preset
        vm.mem_write(TABLE,bytes(table))
        vm.mem_write(CORRECTION,bytes(delta))
        gate_enabled=(gate==0)
        vm.mem_write(GATE,bytes((int(gate!=1),)))
        cfg=bytes((0,0 if gate==2 else 128,0,0,0,0,(0 if gate==3 else 32)+(16 if correction else 0)))
        vm.mem_write(CONFIG,cfg)
        cal=bytearray(b"\xab"*4096)
        pack_into("<hH",cal,0x14c,hue,temp)
        cal[0x150]=0 if gate==4 else 1
        vm.mem_write(OBJ,pack("<I",CAL)+b"\xa5"*4092)
        vm.mem_write(CAL,bytes(cal))
        self.run(OUTER,RETURN,{0:OUTPUT,1:OBJ})
        index=max(2,min(6,temp>>8))-2
        self.lane_values=[]
        expected_numerators=[]
        if gate_enabled:
            # Pair publication computes its second output on independently selected input bank.
            expected=[]
            for channel in (0,1):
                logits=[]
                for selected in (0,1):
                    pos=channel+2*(index+6*preset)
                    if preset==4:
                        pos=channel+2*index
                    fmt,offset=("<H",0 if preset==4 else 0x28) if not selected else ("<h",0x60)
                    bank=delta if preset==4 and not selected else table
                    y0,y1=[unpack_from(fmt,bank,2*k)[0] for k in (pos+offset,pos+offset+2)]
                    if not selected and correction:
                        for endpoint,k in enumerate((channel+2*index,channel+2*index+2)):
                            d=unpack_from("<H",delta,2*k)[0]-unpack_from("<H",table,2*(k+0x18))[0]
                            if endpoint==0: y0+=d
                            else: y1+=d
                    if signed(temp,16)<0x200 or (temp<0x700 and temp%256==0):
                        logits.append(y0)
                    elif temp>=0x700:
                        n=signed(y1*(temp-0x600)-y0*(temp-0x700),32)
                        expected_numerators.append(n)
                        logits.append((-1 if n<0 else 1)*(abs(n)//256))
                    else:
                        logits.append(interpolate(temp,(index+2)*256,(index+3)*256,y0,y1))
                if self.traced:
                    assert [signed(row[1],32) for row in self.events if row[0]==0x63d94b5e][channel*2:channel*2+2]==logits,(temp,hue,preset,gate,correction,channel,logits,self.events)
                self.lane_values.extend(logits)
                expected.append(scale(logits[0],262144+scale(hue-2240,logits[1],6),18)&65535)
        else:
            expected=[4096,4096]
        assert bytes(vm.mem_read(OUTPUT,4))==pack("<2H",*expected),(temp,hue,preset,gate,correction,self.events,expected)
        assert bytes(vm.mem_read(CAL,4096))==cal and bytes(vm.mem_read(OBJ,4096))==pack("<I",CAL)+b"\xa5"*4092
        if self.traced:
            assert self.writes==[(0,2,expected[0]),(2,2,expected[1])]
            assert self.numerators==expected_numerators
            assert sum(row[0]==LANE for row in self.events)==4*gate_enabled
            interpolated=4*int(gate_enabled and 0x200<temp<0x700 and temp%256!=0)
            assert sum(row[0]==INTERP for row in self.events)==interpolated
        return expected

def main():
    image,identity=index_inputs(*sys.argv[1:])
    outputs=[]
    for traced in (True,False):
        vm=Replay(image,traced)
        scalars=[vm.scalar(row) for row in product((-129,-3,-1,0,1,3,129),(-17,5),(5,41),(-27,13),(-12,33))]
        scalars.extend(vm.scalar(row) for row in ((1,0,2,0,1),(1,0,2,0,-1),
            (1,2,0,0,1),(1,2,0,0,-1),(7,5,5,-11,11),
            (2,0,1,0,2147483647),(2,0,1,0,-2147483648)))
        pairs=[vm.pair(t,h,p,g,c,i) for i,(t,h,p,g,c) in enumerate(product(
            (0x1ff,0x200,0x201,0x280,0x2ff,0x300,0x37f,0x401,0x501,0x601,0x6ff,0x700,0x701,0x77f),
            (1800,2240,2600),range(5),range(5),(False,True)))]
        outputs.append((scalars,pairs))
        if traced:
            instructions=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
            starts={}
            for lo,hi in ((INTERP,0x63d90b6c),(LANE,PAIR),(PUBLISH,0x63d94c0e)):
                native={i.address for i in instructions.disasm(image[lo-BASE:hi-BASE],lo)}
                starts[hex(lo)]={"observed":len(native&vm.starts.keys()),"total":len(native),
                                 "unvisited":list(map(hex,sorted(native-vm.starts.keys())))}
    assert outputs[0]==outputs[1]
    payload=json.dumps(outputs[0],separators=(",",":")).encode()
    print(json.dumps({"index":identity,"image":IMAGE_SHA256,"outputs_sha256":sha256(payload).hexdigest(),
                      "scalar_each_profile":len(outputs[0][0]),"paired_each_profile":len(outputs[0][1]),"starts":starts},
                     sort_keys=True,indent=2))

if __name__=="__main__":
    main()
```

## color_lane_axis_boundaries.py

```python
"""Verify high-bit axis selection and signed low-word high-bin extrapolation."""
from itertools import product
import json
import sys

from color_lane_coefficient import IMAGE_SHA256,Replay,index_inputs


def main():
    image,identity=index_inputs(*sys.argv[1:])
    profiles=[]
    for traced in (True,False):
        vm=Replay(image,traced)
        rows=[]
        fixtures=(
            ("uncorrected",False,(0,65535),(65535,0)),
            ("corrected",True,(0,65535),(65535,0)),
        )
        for (case,corrected,lane_a,lane_b), axis in product(fixtures,(0x7fff,0x8000,0xffff)):
            tables={0x28:37,0x29:53,0x2a:29,0x2b:47,
                    0x20:0,0x21:0,0x22:0,0x23:0,
                    0x30:lane_a[0],0x32:lane_a[1],0x31:lane_b[0],0x33:lane_b[1],
                    0x60:59,0x61:71,0x68:0,0x69:0,0x6a:0,0x6b:0}
            adjustments={0:11,1:13,2:17,3:19,8:lane_a[0],10:lane_a[1],9:lane_b[0],11:lane_b[1]}
            output=vm.pair(axis,2240,0,0,corrected,0,(tables,adjustments))
            selected=tuple(tuple(value*(2 if corrected else 1) for value in lane) for lane in (lane_a,lane_b))
            if axis==0x7fff:
                raw=[last*(axis-1536)-first*(axis-1792) for first,last in selected]
                low=[int.from_bytes((x%4294967296).to_bytes(4,"little"),"little",signed=True) for x in raw]
                returns=[(abs(x)//256)*(-1 if x<0 else 1) for x in low]
                assert (raw!=low)==corrected
                if traced:
                    assert vm.numerators==[low[0],0,low[1],0]
            else:
                raw=[]; low=[]
                returns=[lane[0] for lane in selected]
                if traced:
                    assert not vm.numerators
            assert vm.lane_values==[returns[0],0,returns[1],0]
            scaled=[((value*262144+2147483648)%4294967296)-2147483648 for value in returns]
            expected=[((value+(131072 if value>=0 else -131072))//262144)%65536
                      for value in scaled]
            assert output==expected
            rows.append({"axis":hex(axis),"calibration":case,"wide_numerators":raw,"signed_low_words":low,
                         "lane_returns":returns,"published_halfwords":output})
        profiles.append(rows)
    assert profiles[0]==profiles[1]
    print(json.dumps({"image":IMAGE_SHA256,"index":identity,"traced":profiles[0],
                      "hook_free":profiles[1]},sort_keys=True,indent=2))


if __name__=="__main__":
    main()
```
