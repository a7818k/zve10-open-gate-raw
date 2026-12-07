# E2648 — Word-sized panorama origins and alignment of rectangle extents

The stock caller at `0x638b9ba8` passes two unsigned word origins, a width word and a stacked height to the adapter at `0x63d2a720`. The corrected index row `0x63d2a724` starts four bytes after native entry. Its 70-byte indexed extent includes instructions belonging to neighboring adapters. The measured adapter's native body is the half-open interval `[0x63d2a720,0x63d2a760)`.

The adapter constructs a 12-byte record. Each origin becomes a binary32 number using round-to-nearest, ties-to-even. Width is the low halfword with two low bits cleared. Height comes from the low halfword of the stacked argument with one low bit cleared. The adapter sends this record to the [E1996](1996-avcam-panorama-overlap-edge-reuse-and-q15.md) copier and returns 1. Its caller returns 0. The independent model derives the two float encodings directly from integer significands, discarded bits and their halfway values.

Each extraction runs 288 original caller returns in each of two profiles. The cases distinguish 65,535 from 65,536 on each axis, exercise opposite halfway-rounding directions above 2²⁴ and verify that the largest unsigned word rounds to 2³². Distinct odd extents and nonzero upper words distinguish both truncations and alignments. The observed executions check all 19 adapter instructions, the incoming argument words, the copier's complete record and the adapter return. Hook-free executions check all 12 stack bytes, the caller return, preserved registers and stack bounds. The two profiles produce the same result digest.

These wide controls use the packaged empty copier binding. [E2647](2647-avcam-panorama-crop-origin-and-complete-descriptor-return.md) separately reproduces publication for 1,565 bounded crop cases with a populated binding. E1996 credits the record copier. [E7027](7027-avcam-linked-scale-engine-v3-and-batch-1.md) credits the caller and lists the adapter as its callee. This record grades the adapter's own numerical contract once, from UNMAPPED to SPEC_READY. Physical camera output and wide-coordinate consumption after the copier remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python 3.11 or newer with assertions enabled, Unicorn 2.1.4 and the Capstone 5.0.9 Python distribution (binding version 5.0.7). Save the Python fences under their indicated names in a temporary directory whose absolute path is `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
set -eu
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in panorama_rectangle_words; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `panorama_rectangle_words.py` | `2599a40b2309c5fc82732fb194d908bca40ab54bc48b9f9a7db7d0ba4dcc71d8` |

## panorama_rectangle_words.py

```python
"""Verify the numeric packing of a panorama rectangle in its original caller."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import sqlite3
from struct import pack
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE=0x635c6000
CALLER, BL, ENTRY, KEY, COPY = 0x638b9ba8,0x638b9bc0,0x63d2a720,0x63d2a724,0x63d2a41c
STACK,STOP=0x22200000,0x22201000
SP=STACK+2048
R=[getattr(arm,f'UC_ARM_REG_R{i}') for i in range(13)]


def binary32_uint(n):
    if n==0:
        return 0
    exponent=n.bit_length()-1
    shift=exponent-23
    if shift<=0:
        significand=n<<-shift
    else:
        significand,remainder=divmod(n,1<<shift)
        halfway=1<<(shift-1)
        if remainder>halfway or (remainder==halfway and significand&1):
            significand+=1
        if significand==1<<24:
            significand>>=1
            exponent+=1
    return ((exponent+127)<<23) | (significand&0x7fffff)


def replay(image, trace):
    ranges=((CALLER,0x638b9bcc),(ENTRY,0x63d2a760),(COPY,0x63d2a448))
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.ctl_set_cpu_model(arm.UC_CPU_ARM_CORTEX_A9)
    for page in {x&-4096 for x,_ in ranges}:
        vm.mem_map(page,4096,5)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (0x645a3000,0x6432d000):
        vm.mem_map(page,4096,1)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    assert vm.mem_read(0x645a3620,4)==pack('<I',0x6432d684)
    assert vm.mem_read(0x6432d684+0x5c,4)==bytes(4)
    vm.mem_map(STACK,4096,3)
    vm.mem_map(STOP,4096,5)
    vm.reg_write(arm.UC_ARM_REG_C1_C0_2,0xf00000)
    vm.reg_write(arm.UC_ARM_REG_FPEXC,1<<30)
    vm.reg_write(arm.UC_ARM_REG_FPSCR,0)
    inputs,records,returns=[],[],[]
    pcs=set()
    def observe(cpu,pc,size,_):
        assert any(lo<=pc and pc+size<=end for lo,end in ranges)
        if ENTRY<=pc<0x63d2a760:
            pcs.add(pc)
        if pc==ENTRY:
            inputs.append((cpu.reg_read(arm.UC_ARM_REG_LR)&~1,*(cpu.reg_read(reg) for reg in R[:4]),
                           bytes(cpu.mem_read(cpu.reg_read(arm.UC_ARM_REG_SP),4))))
        if pc==COPY:
            assert cpu.reg_read(R[0])==0x6432d684+0x58
            records.append(bytes(cpu.mem_read(cpu.reg_read(R[1]),12)))
        if pc==BL+4:
            returns.append(cpu.reg_read(R[0]))
    if trace:
        vm.hook_add(u.UC_HOOK_CODE,observe)
    axes=(0,1,7,640,65535,65536,65537,(1<<24)-1,1<<24,(1<<24)+1,(1<<24)+3,0xffffffff)
    extents=((127,65),(128,66),(129,67),(130,68),(131,69),(4098,3001),
             (0x00010007,0x00020005),(0xffffffff,0xfffffffe))
    digest=sha256()
    cases=0
    for (j,x),k,(width,height) in product(enumerate(axes),range(3),extents):
        y=axes[(j+1+3*k)%len(axes)]
        vector=(x,y,width,height)
        expected=pack('<2I2H',binary32_uint(x),binary32_uint(y),width&0xfffc,height&0xfffe)
        vm.mem_write(STACK,b'\xa7'*4096)
        saved=[0x59110000+i for i in range(8)]
        for reg,val in zip(R[:12],(*vector,*saved),strict=True):
            vm.reg_write(reg,val)
        vm.reg_write(arm.UC_ARM_REG_LR,STOP|1)
        vm.reg_write(arm.UC_ARM_REG_SP,SP)
        inputs.clear()
        records.clear()
        returns.clear()
        vm.emu_start(CALLER|1,STOP,count=100)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==STOP and vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert vm.reg_read(R[0])==0 and [vm.reg_read(reg) for reg in R[4:12]]==saved
        assert vm.mem_read(SP-52,12)==expected
        assert vm.mem_read(STACK,1536)==b'\xa7'*1536
        assert vm.mem_read(SP,2048)==b'\xa7'*2048
        if trace:
            assert inputs==[(BL+4,0x6432d684,x,y,width,pack('<I',height))]
            assert records==[expected] and returns==[1]
        cases+=1
        digest.update(pack('<4I',*vector)+expected)
    return dict(cases=cases,digest=digest.hexdigest()),pcs


def main():
    if not __debug__:
        raise RuntimeError('Enable Python assertions')
    image=Path(sys.argv[1]).read_bytes()
    assert len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA256
    assert u.__version__=='2.1.4'
    index=Path(sys.argv[2]).resolve()
    identity=verify_index(index)
    with sqlite3.connect(index.as_uri()+'?mode=ro',uri=True) as db:
        assert db.execute('select va,size from function where va between ? and ?',(ENTRY,KEY)).fetchall()==[(KEY,70)]
        assert db.execute("select caller_va,site_va from call_edge where callee_va=? and kind='bl'",(ENTRY,)).fetchall()==[(CALLER,BL)]
    result,pcs=replay(image,True)
    clean,_=replay(image,False)
    decoded={i.address for i in Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[ENTRY-BASE:0x63d2a760-BASE],ENTRY)}
    assert result==clean and pcs==decoded
    print(json.dumps(dict(image=IMAGE_SHA256,index=identity,unicorn=u.__version__,profiles=result,
                          native_starts=len(pcs)),indent=2))


if __name__=='__main__':
    main()
```
