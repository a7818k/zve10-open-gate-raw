# E1792 — Panorama component ratio and weighted accumulation

The input is the 16,674,456-byte ILCE-6400 2.00 `av-cam.bin`, loaded at
`0x635c6000` with SHA-256
`90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
Python 3.15.2, Unicorn 2.1.4 and Capstone 5.0.7 were used. All instruction
and original data reads were offline. The checked original Thumb calls
and arithmetic windows are:

| Original `bl` PC | Function entry | Replayed window | Result |
|---|---|---|---|
| `0x63d2a58c` | `0x638b9db8` | `0x638b9e18` through original return | 274 ordered 32-bit stores, return value 1 |
| `0x63d29eba` | `0x638b9234` | `0x638b93d8` to the boundary at `0x638b9420` | 16 finite-input cases, each with one ratio store and the expected index and counter updates |
| `0x63d29146` | `0x638b9680` | `0x638b9742` to the boundary at `0x638b978e` | 32 cases with bit-exact accumulator results and zero writes |

The table builder carries the original allocation labels
`SA Argument(Cubic Table)` and `SA Argument(Div Table)` at
`0x63f08576` and `0x63f0858f`. The post-allocation tail stores the
provided reciprocal-table pointer to `[r3+0x34]` at `0x638b9e18`.
There are 17 signed cubic coefficients at `0x638b9e7c`. For
`x = i / 8`, the 32-bit result is truncation of 4096 times
`x³ - 2x² + 1` for `i = 0..7` and
`-x³ + 5x² - 8x + 4` for `i = 8..16`.
The subsequent 256 stores at `0x638b9eaa` contain the truncation of
the binary32 expression `262144.0 / i + 0.5` for `i = 1..256`.
The fixture provides the already allocated table addresses and saved stack
frame. The replay stops on the original return to the unmapped sentinel.

The ratio window computes `(f32[sp+0x3c] - f32[sp+0x38]) /
(f32[sp+0x44] - f32[sp+0x40])` in binary32. For zero denominator
it writes a literal zero at `0x638b941a` and leaves `r8` unchanged.
Otherwise it stores the float bits at `0x638b940e` and increments
`r8` for nonnegative ratios in the finite cases. Both paths store to
`u32[r4+0x94]+r5`, increment `r6` by 1 and advance `r5` by 4.
The 16 combinations independently vary both pairs of stack operands.

The weighted window updates the original `s18` accumulator. It
multiplies `1 - s21/s16`, `1 - f32(r0 bits)/s17` and
`u16[r9+8]/65535.0` in binary32. The last divisor is the original
literal at `0x638b97d0`. It converts the signed word produced by
`r10 * (u32[sp+8] + 1 - u32[sp+4])` to binary32 and multiplies it
by the normalized factor before adding it to `s18`. The fixtures set
registers after the earlier math call and vary both fractions, weight,
integer factor and previous accumulator.

Use the companion `verify.py` with local Unicorn and Capstone
installations. It accepts a supplied image and an explicit receipt path
and uses no index, existing receipt or other repository files.

```sh
python verify.py --image /path/to/av-cam.bin --out panorama-receipt.json
```

The original entry and caller addresses are distinct. Phase 0 assigns the ratio and weighted accumulation functions to 9R. Each receives LOCATED credit for the measured window. Phase 0 assigns the table builder to 1C. The 9R update includes its arithmetic as supporting evidence and grants it no function credit. The earlier allocation and math, the full loop behavior, the resulting dimensions and the final pixels remain open.

The complete deterministic receipt, written with the command above, has SHA-256 `8d6b5b9e819ed012644ec41c3710877312f7a4dfeab8bb6ed5d18f4aa96edb39`.

### verify.py

```python
"""Replay three original panorama CPU arithmetic windows without services."""
from argparse import ArgumentParser
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
import unicorn as u
from unicorn import arm_const as a

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CUBIC,DIV,STACK,OBJ,RET=0x10000000,0x10001000,0x10002000,0x10003000,0x10004000
SP=STACK+0x800
TABLE,AREA=0x10005000,0x10006000

def f32(v):
    return unpack("<f",pack("<f",v))[0]

def bits(v):
    return unpack("<I",pack("<f",v))[0]

def run(image,start,stop,registers,writable,fixture,limit,literals=(),return_via_pc=False):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pg=start&~4095
    assert (stop-1)&~4095==pg if not return_via_pc else True
    vm.mem_map(pg,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(pg,image[pg-BASE:pg-BASE+4096])
    for page in {addr&~4095 for addr,data in fixture}|{lo&~4095 for lo,hi in writable}:
        vm.mem_map(page,4096,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for addr,data in fixture:
        vm.mem_write(addr,data)
    vm.reg_write(a.UC_ARM_REG_FPEXC,0x40000000)
    vm.reg_write(a.UC_ARM_REG_FPSCR,0)
    vm.reg_write(a.UC_ARM_REG_SP,SP)
    for reg,val in registers:
        vm.reg_write(reg,val)
    event={"writes":[],"reads":[],"pcs":[]}
    span=(start,0x638b9eb4 if return_via_pc else stop)
    data_ranges=tuple((ad,ad+len(data)) for ad,data in fixture)
    def insn(cpu,pc,size,_):
        if pc==stop and not return_via_pc:
            event["stop"]=pc
            cpu.emu_stop()
            return
        assert span[0]<=pc and pc+size<=span[1], (hex(start),hex(pc))
        event["pcs"].append(pc)
    def memory(cpu,kind,addr,width,value,_):
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr and addr+width<=hi for lo,hi in (*data_ranges,*literals)),hex(addr)
            event["reads"].append((addr,width))
        else:
            assert any(lo<=addr and addr+width<=hi for lo,hi in writable),hex(addr)
            event["writes"].append((cpu.reg_read(a.UC_ARM_REG_PC),addr,width,value&((1<<(8*width))-1)))
    vm.hook_add(u.UC_HOOK_CODE,insn)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    try:
        vm.emu_start(start|1,0,count=limit)
    except u.UcError as e:
        assert return_via_pc and e.errno==u.UC_ERR_FETCH_UNMAPPED and vm.reg_read(a.UC_ARM_REG_PC)==RET,str(e)
        event["stop"]=RET
    assert event.get("stop")==stop
    event["registers"]={k:vm.reg_read(v) for k,v in {
        "r0":a.UC_ARM_REG_R0,"r5":a.UC_ARM_REG_R5,"r6":a.UC_ARM_REG_R6,
        "r8":a.UC_ARM_REG_R8,"s18":a.UC_ARM_REG_S18}.items()}
    return event

def table_test(image):
    r=run(image,0x638b9e18,RET,
          [(a.UC_ARM_REG_R0,DIV),(a.UC_ARM_REG_R1,CUBIC),(a.UC_ARM_REG_R3,OBJ),
           (a.UC_ARM_REG_R2,0)],
          ((CUBIC,CUBIC+68),(DIV,DIV+1024),(OBJ+0x34,OBJ+0x3c)),
          [(SP,pack("<4I",0x21,0x43,0x65,RET|1))],4500,
          ((0x638b9eb4,0x638b9ebc),),True)
    cubic_model=[]
    for i in range(17):
        x=i/8
        polynomial=x*x*x-2*x*x+1 if i<8 else -x*x*x+5*x*x-8*x+4
        cubic_model.append(int(polynomial*4096)&0xffffffff)
    divide_model=[int(f32(f32(262144.0/i)+0.5)) for i in range(1,257)]
    expected=[(0x638b9e18,OBJ+0x34,4,DIV)]
    expected += [(0x638b9e7c,CUBIC+4*i,4,v) for i,v in enumerate(cubic_model)]
    expected += [(0x638b9eaa,DIV+4*i,4,v) for i,v in enumerate(divide_model)]
    assert r["writes"]==expected,(r["writes"][:18],expected[:18])
    assert r["registers"]["r0"]==1
    return r

def ratio_cases(image):
    result=[]
    for left,right,top,bottom in product((10.0,18.0),(10.0,18.0),(4.0,12.0),(4.0,12.0)):
        delta_x=f32(right-left)
        delta_y=f32(bottom-top)
        ratio=0 if delta_y==0 else f32(delta_x/delta_y)
        needs_count=delta_y!=0 and ratio>=0
        r=run(image,0x638b93d8,0x638b9420,
              [(a.UC_ARM_REG_R4,OBJ),(a.UC_ARM_REG_R5,12),(a.UC_ARM_REG_R6,7),(a.UC_ARM_REG_R8,3)],
              ((TABLE,TABLE+64),),[(SP+0x38,pack("<4f",left,right,top,bottom)),(OBJ+0x94,pack("<I",TABLE))],45)
        assert r["writes"]==[(0x638b941a if delta_y==0 else 0x638b940e,TABLE+12,4,bits(ratio))]
        assert (r["registers"]["r5"],r["registers"]["r6"],r["registers"]["r8"])==(16,8,3+needs_count)
        result.append(dict(fixture=[left,right,top,bottom],**r))
    return result

def weighted_cases(image):
    result=[]
    for vx,vy,width,height,weight,count,old in product((0.,4.),(0.,6.),(8.,),(12.,),
                                                      (2,16),(1,3),(0.,1.)):
        x=f32(1-f32(vx/width)); y=f32(1-f32(vy/height))
        factor=f32(f32(x*y)*f32(float(weight)/65535))
        predicted=f32(old+f32(factor*float(count*7)))
        r=run(image,0x638b9742,0x638b978e,
              [(a.UC_ARM_REG_S21,bits(vx)),(a.UC_ARM_REG_S16,bits(width)),
               (a.UC_ARM_REG_S17,bits(height)),(a.UC_ARM_REG_R0,bits(vy)),
               (a.UC_ARM_REG_R9,AREA),(a.UC_ARM_REG_R10,7),(a.UC_ARM_REG_S18,bits(old))],
              (),[(SP+4,pack("<2I",9,8+count)),(AREA+8,pack("<H",weight))],45,
              ((0x638b97d0,0x638b97d4),))
        assert r["registers"]["s18"]==bits(predicted),(vx,vy,weight,count,old,hex(r["registers"]["s18"]),hex(bits(predicted)))
        result.append(dict(fixture=[vx,vy,width,height,weight,count,old],**r))
    return result

def check_calls(image):
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    edges = ((0x63d2a58c, 0x638b9db8), (0x63d29eba, 0x638b9234), (0x63d29146, 0x638b9680))
    for caller, target in edges:
        insn, = decoder.disasm(image[caller-BASE:caller-BASE+4], caller)
        assert insn.mnemonic == "bl" and int(insn.op_str[1:], 16) == target
    return edges

def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--image",type=Path,required=True)
    p.add_argument("--out",type=Path,required=True)
    args=p.parse_args()
    image=args.image.read_bytes()
    assert len(image)==16674456 and sha256(image).hexdigest()==SHA
    out={"image_sha256":SHA,"calls":check_calls(image),"cubic_and_reciprocal":table_test(image),
         "component_ratio":ratio_cases(image),"weighted_accumulation":weighted_cases(image)}
    args.out.write_text(json.dumps(out,separators=(",",":"))+"\n")
    print(len(out["cubic_and_reciprocal"]["writes"]),"table stores;",
          len(out["component_ratio"]),"ratio cases;",
          len(out["weighted_accumulation"]),"weighted cases")

if __name__=="__main__":
    main()
```
