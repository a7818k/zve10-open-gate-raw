# E2567 — Movie noise-reduction lane selection at all three original callers

The movie noise-reduction selector reads a 32-bit mode from request +0x5c and publishes six bytes. Its first load at `0x6397ca18` precedes the fixed 384-byte prologue at `0x6397ca1a`. All three indexed incoming calls target that first load. The native return is at `0x6397cb7e`. One [E7020](7020-avcam-linked-scale-engine-v2-and-batch-1.md) DECOMPILED row advances to SPEC_READY for the normal selection rules below.

| Mode | Calibration selection | Six output lanes |
| --- | --- | --- |
| 0, 1 | Sensitivity band from request +0x9c, a word in 0–2 | Copy all six bytes of the selected row. |
| 2, 4, 7 | Fixed row at the start of the movie calibration bank | Copy all six bytes. The sensitivity word is unused. |
| 3, 5, 6 | Sensitivity band from request +0x9c, a word in 0–2 | Copy lanes 0, 1, 4 and 5. Set lanes 2 and 3 to one. |

The three sensitivity rows begin at calibration offsets +0xb80, +0xb88 and +0xb90. The two bytes of spacing after each six-lane row do not enter the output. The original code copies calibration byte values at their full width, including 128, 254 and 255 in the prepared rows. On the forced route the store order is 0, 2, 3, 1, 4, 5. The other two routes use increasing lane order. Every admitted mode leaves one in r0. Requests above mode 7 and invalid sensitivity words on a band-indexed mode lead to diagnostics outside the contract. The two mode masks 0x94 and 0x68 leave only modes 0 and 1 for the last ordinary dispatch.

The replay starts at the two original argument instructions before each BL. The first call at `0x6397ec68` supplies the output from r4 and request from SP+4. The calls at `0x6397f174` and `0x6397f1aa` use a local output at SP+4 and request at SP+0xac. Each stops at its genuine return address before subsequent caller processing. The code observer confirms the actual entry, link register and six ordered stores. A fresh hook-free VM validates the same result, caller stack outside the callee frame and saved registers.

Stock bytes and three staged calibration patterns differentiate the bank and output ordering. All eight modes run at every call site. The fixed-row route additionally accepts the full-word sensitivity fixtures 0x100, 0x80000002 and 0xffffffff. Each extraction executes 132 cases at each call site, for 396 observed returns, 2,376 ordered stores and 396 hook-free controls. All 114 ordinary instructions and 16 admitted explicit conditional edges execute. The earlier movie calibration record documents partial mode behavior. The fixed ledger and manual histories at `3f861ca7` and `ce54bbd2` show only the E7020 entry for this routine. Input production and optical effects remain open.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in movie_nr_modes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `movie_nr_modes.py` | `8508bbd6377658bc201d82447e99484022145374a5a00c399093303679446fc3` |

## movie_nr_modes.py

```python
"""Replay the three stock callers of the six-lane movie NR selector."""
from hashlib import sha256
from pathlib import Path
import json
import sqlite3
from struct import pack_into, unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
import unicorn as u
from unicorn import arm_const as arm
from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
ENTRY, KEY, END = 0x6397ca18, 0x6397ca1a, 0x6397cb80
SITES = ((0x6397eb20, 0x6397ec68), (0x6397ed10, 0x6397f174), (0x6397ed10, 0x6397f1aa))
FIXED_BANK, ISO_BANK = 0x64338b70, 0x64336658
STACK, EXTERNAL = 0x23300000, 0x23302000
SP = STACK + 0x400
CLEAN = bytes([0xcd]) * 4096
REGS = [getattr(arm, 'UC_ARM_REG_R'+str(i)) for i in range(13)]
ORDINARY = ((ENTRY,0x6397caae), (0x6397cac4,0x6397cb34),
            (0x6397cb4a,0x6397cb66), (0x6397cb7c,END))

def calibrated_rows(image, variant):
    offsets = (FIXED_BANK, *(ISO_BANK + 0xb80 + 8*i for i in range(3)))
    if variant == 0:
        return [image[pos-BASE:pos-BASE+6] for pos in offsets]
    if variant == 1:
        return [bytes((row*43+lane*23+1) % 256 for lane in range(6)) for row in range(4)]
    if variant == 2:
        return [bytes((255, 0, 254, 2, 128, 127)[(i+row)%6] for i in range(6))
                for row in range(4)]
    return [bytes((0, 0, 0, 0, 0, 0)) for _ in offsets]

def expected_row(rows, mode, band):
    if mode in (2,4,7):
        return rows[0], range(6)
    selected = rows[1+band]
    if mode in (3,5,6):
        return selected[:2]+b'\x01\x01'+selected[4:], (0,2,3,1,4,5)
    return selected, range(6)

def identify(image, index):
    identity = verify_index(index)
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        rows=db.execute('select va,size,region from function where va between ? and ?', (ENTRY,KEY+1))
        assert rows.fetchall()==[(KEY,384,'code')]
        edges=db.execute('select caller_va,site_va from call_edge where callee_va in (?,?) order by site_va', (ENTRY,KEY))
        assert edges.fetchall()==list(SITES)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    expected=set()
    branches=set()
    for lo,hi in ORDINARY:
        ops=list(md.disasm(image[lo-BASE:hi-BASE],lo))
        assert sum(ins.size for ins in ops)==hi-lo
        expected.update(ins.address for ins in ops)
    for ins in md.disasm(image[ENTRY-BASE:END-BASE],ENTRY):
        if ins.address in expected and ins.mnemonic.split('.')[0] in ('beq','bne','bhi'):
            for target in (ins.address+ins.size, int(ins.op_str.lstrip('#'),16)):
                if target in expected:
                    branches.add((ins.address,target))
    for _,site in SITES:
        ins,=md.disasm(image[site-BASE:site-BASE+4],site)
        assert (ins.mnemonic,ins.op_str)==('bl',f'#{ENTRY:#x}')
    for addr,target in ((0x645a6b04,FIXED_BANK),(0x645a8eb8,ISO_BANK)):
        assert unpack_from('<I',image,addr-BASE)[0]==target
    return identity, expected, branches

def replay(image, site, observed, ordinary_pcs, admitted_edges):
    start, stop = site-4, site+4
    first = site==SITES[0][1]
    receiver = EXTERNAL+32 if first else SP+4
    request = SP+4 if first else SP+0xac
    cpu=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    calibration=(FIXED_BANK, *(ISO_BANK+0xb80+8*i for i in range(3)))
    stock_pages={v&~4095 for v in (ENTRY,END-1,start,stop,0x645a6b04,0x645a8eb8,*calibration)}
    for page in stock_pages:
        cpu.mem_map(page,4096,5 if page in {ENTRY&~4095, start&~4095} else 1)
        cpu.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,EXTERNAL):
        cpu.mem_map(page,4096,3)
    calls=[]; stores=[]; seen=set(); edges=set(); previous=None
    def instruction(vm,pc,size,_):
        nonlocal previous
        assert pc in ordinary_pcs or start<=pc<=site,hex(pc)
        if pc in ordinary_pcs:
            seen.add(pc)
            edges.add((previous,pc))
        previous=pc
        if pc==ENTRY:
            calls.append(tuple(vm.reg_read(x) for x in (REGS[0],REGS[1],arm.UC_ARM_REG_LR)))
    def written(vm,access,address,width,value,_):
        if SP-24<=address<SP:
            return
        assert receiver<=address<receiver+6 and width==1
        stores.append((address-receiver,value))
    if observed:
        cpu.hook_add(u.UC_HOOK_CODE,instruction)
        cpu.hook_add(u.UC_HOOK_MEM_WRITE,written)
    digest=sha256(); count=0; observed_stores=0
    for variant in range(4):
        rows=calibrated_rows(image,variant)
        for address,values in zip(calibration,rows,strict=True):
            cpu.mem_write(address,values)
        for mode in range(8):
            bands=(0,1,2,0x100,0x80000002,0xffffffff) if mode in (2,4,7) else (0,1,2)
            for band in bands:
                page=bytearray(CLEAN)
                pack_into('<I',page,request-STACK+0x5c,mode)
                pack_into('<I',page,request-STACK+0x9c,band)
                cpu.mem_write(STACK,bytes(page));cpu.mem_write(EXTERNAL,CLEAN)
                saved=[0x64300000+i for i in range(13)]
                if first: saved[4]=receiver
                cpu.reg_write(arm.UC_ARM_REG_CPSR,0x33)
                for reg,value in zip(REGS,saved,strict=True): cpu.reg_write(reg,value)
                cpu.reg_write(arm.UC_ARM_REG_SP,SP);cpu.reg_write(arm.UC_ARM_REG_LR,0x10101011)
                previous=None; calls.clear(); stores.clear()
                cpu.emu_start(start|1,stop,count=180)
                result,order=expected_row(rows,mode,band)
                assert cpu.reg_read(arm.UC_ARM_REG_PC)==stop and cpu.reg_read(arm.UC_ARM_REG_SP)==SP
                assert [cpu.reg_read(r) for r in REGS[4:12]]==saved[4:12]
                assert cpu.reg_read(REGS[0])==1
                external=bytearray(CLEAN)
                dest,offset=(external,receiver-EXTERNAL) if first else (page,receiver-STACK)
                dest[offset:offset+6]=result
                assert cpu.mem_read(EXTERNAL,4096)==external
                assert cpu.mem_read(STACK,SP-24-STACK)==page[:SP-24-STACK]
                assert cpu.mem_read(SP,STACK+4096-SP)==page[SP-STACK:]
                if observed:
                    assert calls==[(receiver,request,site+5)]
                    assert stores==[(i,result[i]) for i in order]
                    observed_stores+=len(stores)
                digest.update(mode.to_bytes(4,'little')+band.to_bytes(4,'little')+result)
                count+=1
    if observed:
        assert seen==ordinary_pcs and admitted_edges<=edges
    return (count,digest.hexdigest()), observed_stores

def main(image_arg,index):
    image=Path(image_arg).read_bytes()
    assert __debug__ and sha256(image).hexdigest()==IMAGE_SHA256
    logical,pcs,edges=identify(image,index)
    artifact={}
    for _,site in SITES:
        out,stores=replay(image,site,True,pcs,edges)
        control,_=replay(image,site,False,pcs,edges)
        assert out==control
        artifact[hex(site)]={'returns_per_profile':out[0],'output_digest':out[1],'ordered_stores':stores}
    print(json.dumps({'stock':IMAGE_SHA256,'index':logical,'ordinary_instruction_starts':len(pcs),
                      'ordinary_conditional_edges':len(edges),'sites':artifact},indent=2,sort_keys=True))

if __name__=='__main__':
    main(*sys.argv[1:])
```
