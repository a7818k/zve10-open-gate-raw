# E2376 — Astra image-size presets and local geometry calls

- **Date:** 2026-11-30

The original S9R routines at `0x63b1e928` and `0x63b1eab0` read a 32-bit preset from the private image record at offset `+0x0c`. Each clears its own four-byte stack target and calls the original preset helper at `0x63dacb40`. Presets 0, 1, 2 and 4 produce the unsigned halfword pairs 640×360, 640×480, 640×426 and 640×480 respectively and return 1. Preset 3 returns 0 with the cleared pair unchanged. The replay covers exactly these five encodings. [E2231](2231-avcam-continuous-astra-output-size-geometry.md) independently shows the same helper in its photographic size calculation.

| Original S9R entry | Incoming call | Preset BL | S2C wrapper BL |
|---|---|---|---|
| `0x63b1e928` | `0x63b1efb8` | `0x63b1e938` | `0x63b1e9a8` |
| `0x63b1eab0` | `0x63b1f22a` | `0x63b1eac0` | `0x63b1eb30` |

When a preset is available and the diagnostic bit is clear, the caller zeros the eight-byte aligned rectangle on its stack and uses the original ARM fill routine at `0x63ab877c` to clear the separate 16-byte options record. It passes the original image record, the preset target and the two independent stack buffers directly to its matching [E2375 S2C wrapper](2375-avcam-astra-image-size-caches.md). The wrapper retains the current native flag on matching dimensions, or calls the [E2235 geometry child](2235-avcam-requested-image-size-and-rectangle-alignment.md) on a changed size and stores the resulting validity. The upper caller then returns the wrapper's byte in `r0`. The unchanged-size branch leaves both initialized buffers zero. The changed-and-fit path replaces both outputs with native geometry results. A changed but too-small geometry clears validity after writing only the options mode; this route reaches the lower diagnostic call before the upper caller returns.

The verifier loads original linked pointer words unchanged and supplies private values for the selected cache, validity and policy bytes. On an available preset, diagnostic bit 2 selects the upper report before clearing the output buffers even if the underlying cache matches. Unavailable preset 3 reaches a separate report before that policy decision. The replay stops at upper sites `0x63b1e968/0x63b1eaf0` and `0x63b1e982/0x63b1eb0a`, respectively, or at lower no-fit sites `0x63b1e8f2/0x63b1ea7a`. Each stop is before execution of the diagnostic call. Diagnostic delivery, post-report continuation and the upstream runtime record producer are outside this evidence.

Per extraction, 1,080 positive-dimension trials comprise 144 retained and 168 changed-and-fit native returns, plus 264 lower no-fit, 288 upper enabled-report and 216 unavailable-preset stops. A second pass on each extraction repeats all 1,080 with the code guard retained and memory callbacks removed. A halfword oracle checks stack records and geometry output independently from the firmware. The instrumented pass checks preset publication, exact initialization and output stores, local canaries and both separate cache records. Quiet paths check preserved registers, restored SP and the original return.

A further 480 cases per extraction cross selectors 0, 1 and 3 independently with precision variants 0 through 3. For each available preset, fixtures put the horizontal capacity exactly at the requested width or one alignment pitch below it, and the vertical capacity at the requested height or two pixels above it. The verifier checks the complete 24 output bytes at both monitored and unmonitored returns or stops. It includes retained validity 255 and a report bit combined with an unrelated high bit. The 192 no-fit cases, 96 successful updates, 96 cache hits and 96 upper report stops reproduced on both stock extracts.

## Attribution and grade

The 160-byte starts advance independently from UNMAPPED to DECOMPILED in S9R. The stock incoming BLs resolve them to photographic contexts. The prior ledgers have no address credits for either row. E2375 records call ownership in its membership check and credits only the separate S2C routines. E2231 and E2235 provide reused numerical context. The preset helper, fill, E2375 wrappers, geometry child, higher callers and tags receive no further credit here.

## Reproduction

Use the 16,674,456-byte ILCE-6400 2.00 stock ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the three Python blocks under their indicated names in one directory. Set `PACKET` to that directory, `IMAGE_A` and `IMAGE_B` to the local stock extractions, and `INDEX_DIR` to a new directory. From the repository root, use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -m tools.research.avcam_indexer index "$IMAGE_A" --out "$INDEX_DIR"
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/thresholds.py" "$IMAGE_A" > thresholds.json
python -B "$PACKET/thresholds.py" "$IMAGE_B" > thresholds-repeat.json
cmp thresholds.json thresholds-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$INDEX_DIR/avcam_map.sqlite"
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$INDEX_DIR/avcam_map.sqlite"
```

The primary receipt has SHA-256 `fb1f5b0c230faaa84270c40ccdf2d80a34132945d1cce50f1559a16184f9dd16` and the threshold receipt has SHA-256 `8c75879213bff1862421b86c374f32fd9154f4cc86429f95d249421851086f05`. Membership defaults to the upstream baseline and this record's E2375 parent. It was also checked against the concurrent photographic work at `357445a5`.

### verify.py

```python
"""Replay two stock Astra preset callers through their native geometry children."""
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, ALIGN, SIZE, TABLE = 0x63767ca8, 0x637676c0, 0x63cd27a0, 0x63e05de0
COPY = 0x63ab8098
STACK, SOURCE, RETURN = (0x10000000+i*4096 for i in range(3))
SP = STACK+0x800
FRAME = SP-0x38
RESULT, OPTIONS = FRAME+0x1c, FRAME+0xc
PRESET, CLEAR = 0x63dacb40, 0x63ab877c
PRESETS = {0:(640,360), 1:(640,480), 2:(640,426), 3:None, 4:(640,480)}
R = [getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63767cd2),(0x63767ce6,0x63767cec),(0x63767db4,0x63767e18),
        (0x63767e24,0x63767e74),(0x63767e78,0x63767ec0),
        (ALIGN,0x6376770c),(SIZE,0x63cd27b8),(COPY,0x63ab829c))
ROM = ((0x6376770c,0x63767710),(TABLE+8,TABLE+24))


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==SHA
    return image


def oracle(rect, target, variant):
    a,b,c,d = rect
    tw,th = target
    pitch = 4 if variant > 1 else 2
    c_next = (c+pitch-1)//pitch*pitch
    d_next = (d+1)//2*2
    a_next = (a+c-c_next)//pitch*pitch
    b_next = (b+d-d_next)//2*2
    bounds = (a_next if pitch==2 else (a_next-4)//2,b_next)
    align_mode = 0 if pitch==2 else 2
    if bounds[0] < tw or bounds[1] <= th:
        return 1,(None,align_mode,None,None,None),None,bounds
    flags = tuple(int(bound<2*extent) for bound,extent in zip(bounds,target))
    chosen = (tw if flags[0] else 2*tw, th+1 if flags[1] else 2*th)
    return 0,(*chosen,align_mode,*flags),(a_next,b_next,c_next,d_next),bounds


HOSTS = (
    (0x63b1e840,0x28,0x645ab460,0x6443c952,0x645a85c8,0x6449a943),
    (0x63b1e9c8,0x14,0x645a6340,0x6443c94e,0x645a479c,0x6449a942),
)
POLICY_PTR, POLICY = 0x645a33d4,0x6443a11e
WIDTH_RECORD = SOURCE


def native(image, host, upper, canvas, preset, old, saved, marker, selector, variant, monitored):
    start,field,cache_slot,cache,status_slot,status_addr = host
    target=PRESETS[preset]
    local_rom = ((start+0xc8,start+0xe8), (cache_slot,cache_slot+4),
                 (status_slot,status_slot+4),(POLICY_PTR,POLICY_PTR+4))
    code_ranges = (*CODE,(start,start+0xc6),(upper,upper+0x88),
                   (PRESET,PRESET+0x3a),(CLEAR,CLEAR+0x11c))
    data_ranges = (*ROM,*local_rom,(upper+0x88,upper+0xa0),
                   (PRESET+8,PRESET+13),(POLICY+0xf7,POLICY+0xf8),
                   (cache,cache+4),(status_addr,status_addr+1))
    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    private = ((cache,cache+4),(status_addr,status_addr+1),(POLICY+0xf7,POLICY+0xf8))
    scratch_pages = {lo&~4095 for lo,_ in private}
    for page in {p for lo,hi in (*code_ranges,*data_ranges)
                 for p in range(lo&~4095,(hi+4095)&~4095,4096)}:
        prot = u.UC_PROT_READ
        if page in scratch_pages:
            prot |= u.UC_PROT_WRITE
        if any(lo<page+4096 and hi>page for lo,hi in code_ranges):
            prot |= u.UC_PROT_EXEC
        vm.mem_map(page,4096,prot)
        vm.mem_write(page,image[page-BASE:page-BASE+4096])
    for page in (STACK,SOURCE):
        vm.mem_map(page,4096,u.UC_PROT_READ|(u.UC_PROT_WRITE if page!=SOURCE else 0))
        vm.mem_write(page,b"\xa5"*4096)
    vm.mem_map(RETURN,4096,u.UC_PROT_EXEC)
    for slot,dest in ((cache_slot,cache),(status_slot,status_addr),(POLICY_PTR,POLICY)):
        assert unpack_from("<I",image,slot-BASE)[0]==dest
    vm.mem_write(cache-1,b"\x95"+pack("<2H",*old)+b"\x96")
    vm.mem_write(status_addr-1,bytes((0x97,saved,0x98)))
    vm.mem_write(POLICY+0xf7,bytes((marker,)))
    vm.mem_write(WIDTH_RECORD,pack("<2H",*canvas))
    vm.mem_write(WIDTH_RECORD+field+4,pack("<2I",selector,variant))
    vm.mem_write(WIDTH_RECORD+0xc,pack("<I",preset))
    initial = [WIDTH_RECORD]+[0xface0000+i for i in range(1,13)]
    for reg,value in zip(R,initial): vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    expected_cache,expected_flag = old,saved
    ready=target is not None and not marker&4
    expected_bytes = bytearray(bytes((0 if ready else 0xa5,))*24)
    expected_stores = []
    expected_child = None
    expected_stop = RETURN
    if target is None:
        outcome="unavailable_preset"
        expected_stop=upper+0x5a
    elif marker&4:
        outcome="report_gate"
        expected_stop=upper+0x40
    elif old==canvas:
        outcome="retained"
    else:
        rect=(*canvas,0,0)
        expected_child,opts,out,_ = oracle(rect,target,variant)
        expected_cache=canvas
        expected_flag=int(expected_child==0)
        expected_stores=[(cache,2,canvas[0]),(cache+2,2,canvas[1])]
        if expected_child:
            outcome="no_fit"
            expected_stop=start+0xb2
            expected_bytes[4:8]=pack("<I",opts[1])
            expected_stores.append((OPTIONS+4,4,opts[1]))
        else:
            outcome="published"
            expected_bytes[16:24]=pack("<4H",*out)
            expected_bytes[:16]=pack("<2H3I",*opts)
            expected_stores.extend([(OPTIONS+4,4,opts[2]),(OPTIONS+2,2,opts[1]),
                                    (OPTIONS+8,4,opts[3]),(OPTIONS+12,4,opts[4]),
                                    (OPTIONS,2,opts[0])])
            expected_stores.extend((RESULT+i,4,int.from_bytes(expected_bytes[16+i:20+i],"little"))
                                   for i in (0,4))
        expected_stores.append((status_addr,1,expected_flag))
    children,stores=[],[]
    private_stores=[]

    def contents(addr,n):
        return bytes(vm.mem_read(addr,n))

    def code(_,pc,size,__):
        assert any(lo<=pc<pc+size<=hi for lo,hi in code_ranges),hex(pc)
        if pc==PRESET:
            assert [vm.reg_read(r) for r in R[:2]]==[preset,FRAME+0x24]
            assert contents(FRAME+0x24,4)==bytes(4)
            children.append("preset")
        if pc==upper+0x14:
            assert vm.reg_read(R[0])==int(target is not None)
            assert contents(FRAME+0x24,4)==(pack("<2H",*target) if target else bytes(4))
        if pc==CLEAR:
            assert [vm.reg_read(r) for r in R[:3]]==[OPTIONS,0,16]
            children.append("clear")
        if pc==start:
            assert [vm.reg_read(r) for r in R[:4]]==[WIDTH_RECORD,FRAME+0x24,RESULT,OPTIONS]
            assert contents(OPTIONS,24)==bytes(24)
            assert contents(FRAME+0x24,4)==pack("<2H",*target)
            children.append("wrapper")
        if pc==ENTRY:
            args=[vm.reg_read(r) for r in R[:4]]
            frame=vm.reg_read(arm.UC_ARM_REG_SP)
            assert args==[frame+0x18,WIDTH_RECORD,FRAME+0x24,WIDTH_RECORD+field-4]
            assert contents(frame+0x18,8)==pack("<4H",*canvas,0,0)
            assert contents(frame,20)==pack("<5I",WIDTH_RECORD+field,selector,variant,RESULT,OPTIONS)
            children.append("entry")
        if pc==start+0x98:
            assert vm.reg_read(R[0])==expected_child
            children.append("return")

    def access(_,kind,addr,size,value,__):
        if SP-0x100<=addr<addr+size<=SP:
            if kind==u.UC_MEM_WRITE and OPTIONS<=addr<addr+size<=FRAME+0x28:
                private_stores.append((addr,size,value&((1<<(8*size))-1)))
            return
        if kind==u.UC_MEM_READ:
            allowed=(*data_ranges,(WIDTH_RECORD,WIDTH_RECORD+4),(WIDTH_RECORD+0xc,WIDTH_RECORD+0x10),
                     (WIDTH_RECORD+field+4,WIDTH_RECORD+field+12),
                     (OPTIONS+4,OPTIONS+8))
            assert any(lo<=addr<addr+size<=hi for lo,hi in allowed),(hex(addr),size)
        else:
            assert any(lo<=addr<addr+size<=hi for lo,hi in (*private,(RESULT,RESULT+8),
                                                           (OPTIONS,OPTIONS+16))),(hex(addr),size)
            stores.append((addr,size,value&((1<<(8*size))-1)))

    vm.hook_add(u.UC_HOOK_CODE,code)
    if monitored: vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,access)
    vm.emu_start(upper|1,expected_stop,count=900)
    assert vm.reg_read(arm.UC_ARM_REG_PC)==expected_stop
    assert children==["preset"]+(["clear","wrapper"] if ready else [])+(
        ["entry","return"] if expected_child is not None else [])
    if monitored:
        assert stores==[x for x in expected_stores if x[0]<STACK or x[0]>=SP],stores
        inner=[x for x in expected_stores if OPTIONS<=x[0]<FRAME+0x24]
        prepared=[(FRAME+0x24,4,0)]
        if target is not None:
            prepared.extend(((FRAME+0x24,2,target[0]),(FRAME+0x26,2,target[1])))
        if ready:
            prepared.extend((address,4,0) for address in (RESULT,RESULT+4,
                                                           OPTIONS,OPTIONS+4,OPTIONS+8,OPTIONS+12))
        assert private_stores==prepared+inner,(private_stores,prepared+inner)
    assert contents(cache-1,6)==b"\x95"+pack("<2H",*expected_cache)+b"\x96"
    assert contents(status_addr-1,3)==bytes((0x97,expected_flag,0x98))
    actual=contents(OPTIONS,24)
    assert actual==expected_bytes,(actual.hex(),expected_bytes.hex())
    assert contents(OPTIONS-4,4)==b"\xa5"*4
    if expected_stop==RETURN:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
        assert all(vm.reg_read(R[i])==initial[i] for i in range(4,12))
        assert vm.reg_read(R[0])==expected_flag
    return outcome,expected_stop,actual.hex()


def replay(image):
    rows = []
    counts={}
    for (host,upper),canvas,preset,prior_delta,marker,(selector,variant) in product(
            zip(HOSTS,(0x63b1e928,0x63b1eab0)),((638,358),(646,428),(1300,964)),PRESETS,
            ((0,0),(-2,0),(0,-2),(-2,-2)),(0,4,0x80),((0,0),(1,2),(3,3))):
        old=tuple(a+b for a,b in zip(canvas,prior_delta))
        saved=0 if selector==0 else 1
        args=(image,host,upper,canvas,preset,old,saved,marker,selector,variant)
        actual=native(*args,True)
        assert actual==native(*args,False)
        counts[actual[0]]=counts.get(actual[0],0)+1
        rows.append((upper,canvas,preset,old,saved,marker,selector,variant,actual))
    return {"image":SHA,"cases":len(rows),"matching_unhooked_memory_cases":len(rows),
            "outcomes":counts,"result_sha256":sha256(json.dumps(rows).encode()).hexdigest()}


if __name__=="__main__":
    print(json.dumps(replay(stock(sys.argv[1])),sort_keys=True))
```

### thresholds.py

```python
"""Check independent witness cases on the two native preset-to-geometry paths."""
from collections import Counter
import json
from struct import pack
import sys
from verify import HOSTS, RETURN, native, stock

def extra(image):
    counts = Counter()
    for host, upper in zip(HOSTS, (0x63b1e928, 0x63b1eab0)):
        for preset, height in ((0, 360), (1, 480), (2, 426), (4, 480)):
            for selector in (0, 1, 3):
                for variant in range(4):
                    wide = variant >= 2
                    width, pitch, mode = (1284, 4, 2) if wide else (640, 2, 0)
                    fit = (width, height + 2)
                    cases = [
                        (fit, (1, 2), 0x80, 'published', RETURN,
                         pack('<2H3I4H', 640, height + 1, mode, 1, 1, *fit, 0, 0)),
                        (fit, fit, 0x80, 'retained', RETURN, bytes(24)),
                        ((width - pitch, height + 2), (1, 2), 0x80, 'no_fit',
                         host[0] + 0xb2, pack('<II', 0, mode) + bytes(16)),
                        ((width, height), (1, 2), 0x80, 'no_fit', host[0] + 0xb2,
                         pack('<II', 0, mode) + bytes(16)),
                        (fit, fit, 0x84, 'report_gate', upper + 0x40, b'\xa5' * 24),
                    ]
                    for canvas, cache, marker, reason, stop, output in cases:
                        args = (image, host, upper, canvas, preset, cache, 255,
                                marker, selector, variant)
                        expected = (reason, stop, output.hex())
                        assert native(*args, True) == native(*args, False) == expected
                        counts[reason] += 1
    return dict(sorted(counts.items()))

if __name__ == '__main__':
    print(json.dumps(extra(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check exact S9R preset callers in the stock image, index and prior ledgers."""
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research.avcam_shards import _signals, _own_domains, _propagate
from verify import BASE, HOSTS, PRESET, SHA, stock

REFS = ("fa7efbe8", "b42736ad5e21e33775311bd41be0d975560dba5f")
ROWS = ((0x63b1e928,0x63b1efb8,0x63b1eee6),(0x63b1eab0,0x63b1f22a,0x63b1f122))
PRIOR = "docs/evidence/2375-avcam-astra-image-size-caches.md"


def git(*args):
    return subprocess.check_output(("git",*args),text=True)


def main(image_path,index_path,*refs):
    image=stock(image_path)
    db=sqlite3.connect(Path(index_path).resolve().as_uri()+"?mode=ro",uri=True)
    data=_signals(db)
    assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
    domains=_propagate(_own_domains(data),data)
    md=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    for (va,site,caller), host in zip(ROWS,HOSTS):
        assert db.execute("select size,region,origins from function where va=?",(va,)).fetchone()==(
            160,"code","prologue")
        assert domains.get(va,"9R")=="9R"
        for address,owner,target in ((site,caller,va),(va+0x10,va,PRESET),(va+0x80,va,host[0])):
            assert (owner,target) in data["calls"]
            assert db.execute("select 1 from call_edge where site_va=? and caller_va=? and callee_va=?",
                              (address,owner,target)).fetchone()
            op,=md.disasm(image[address-BASE:address-BASE+4],address)
            assert op.mnemonic=="bl" and int(op.op_str.lstrip("#"),0)==target
    for ref in refs or REFS:
        ref=git("rev-parse",ref).strip()
        paths=("docs/evidence","docs/avcam-map")
        for va,_,_ in ROWS:
            result=subprocess.run(("git","grep","-il",hex(va),ref,"--",*paths),
                                  capture_output=True,text=True)
            assert result.returncode in (0,1),result.stderr
            files=result.stdout.splitlines()
            if files:
                assert files==[f"{ref}:{PRIOR}"],(ref,hex(va),files)
                text=git("show",f"{ref}:{PRIOR}")
                assert any(hex(va+0x80) in line and "0x63b1e" in line for line in text.splitlines())
                assert "Both rows advance S2C UNMAPPED" in text
        print(ref,"stock S9R starts, native BLs and no prior address grades verified")


if __name__=="__main__":
    main(*sys.argv[1:])
```
