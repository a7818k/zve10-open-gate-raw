# E1872 — Returned FC scores and their EXIF byte fields

E1860 located the stock face-score interpolation function at `0x63b0a084` and verified its arithmetic up to the reporting call. This replay runs the original reporter's masked path and the normalizer's epilogue. The normalizer returns the expected unsigned value in r0, restores the stack and preserves r4–r11 for every signed 16-bit input. Two additional calls check the minimum and maximum signed 32-bit integers. The five original incoming calls resolve to the same previously counted 136-byte S9R entry.

The 20 stock four-byte table records at `0x63e69a2c` consist of a signed halfword knot followed by an unsigned byte ordinate and padding. The tested result is 16 below the first knot and 100 at or above the last. At intermediate x the original returns the lower ordinate plus the nearest integer to the nonnegative change between ordinates, with half-ties rounded up. The independent oracle uses binary search and integer arithmetic. Each original reporting call also receives the input, interpolated output and first strictly greater knot index, or 20 on the upper tail.

The mask getter and the reporter both execute from the pinned image. The original slot at `0x645a5c6c` points to `0x643b64d8`. The fixture stages `0x800` and `0x52000` at offsets +0xe0 and +0xe4. Category 1 selects the latter word. Shifting it right by the report level (11) gives `0xa4`, whose low bit is clear. The verifier requires the stock report branch, followed by the normalizer's return, in every direct case. The input used by a real camera to select its diagnostic mask is outside this contract.

| EXIF consuming window | Record type byte | Signed input field | Result |
| --- | --- | --- | --- |
| `0x63d9f34c` to `0x63d9f366` | +0x4d | +0x40 | Store one byte at the staged output pointer +3 |
| `0x63d9f828` to `0x63d9f842` | +0x4b | +0x3e | Store one byte at the staged output pointer +3 |

For type 2 the original reads the signed halfword, calls the normalizer and stores its result. For types 0, 1, 3 and 255 both windows skip the score read and store 255. In each layout, 63 score values cover all knots and both neighbors, zero, and the signed halfword endpoints. The 630 consumer runs check every input-record read, the single destination store and its neighbors. The stop is immediately after that store. The containing face list writers retain their existing grades.

The ILCE-6400 v2.00 input is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The corrected SQLite index supplies all five incoming edges and the source-string cross-reference. The format address is verified directly from the original literal and PC calculation. The complete native return and consumer results advance the existing E1860 function from LOCATED to SPEC_READY for this numerical contract. The indexed function count stays the same.

Run with Python, Unicorn 2.1.4 and Capstone 5.0.7. The two receipts matched SHA-256 `49477610a6d2be42fdb11b77a650168e9b989c36a32b6b5a0218ffea3b1bd8b7`.

```sh
python verify.py "$ORIL_IMAGE" > first.json
python verify.py "$ORIL_IMAGE" > second.json
cmp first.json second.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX"
```

### verify.py

```python
"""Verify full signed face-score returns and the two EXIF score-byte consumers."""
from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import pack, unpack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635C6000
DIGEST = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, LOGGER, TABLE = 0x63B0A084, 0x63DAC866, 0x63E69A2C
SLOT, MASK = 0x645A5C6C, 0x643B64D8
DIVIDER = 0x635D9DA0
CALLERS = (0x63B19728, 0x63B1A642, 0x63D9DE0E, 0x63D9F35A, 0x63D9F836)
WINDOWS = ((0x63D9F34C,0x63D9F366,0x4D,0x40), (0x63D9F828,0x63D9F842,0x4B,0x3E))
STACK, SRC, OUT, END = 0x10000800, 0x10002000, 0x10003000, 0x10004000
REG = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]
CODE = ((ENTRY,0x63B0A0FE), (0x635D9B28,0x635DA034), (LOGGER,0x63DAC87A),
        (0x63DAC88A,0x63DAC88E), (0x63B1BDC4,0x63B1BDE8)) + tuple(w[:2] for w in WINDOWS)
LITERALS = (0x63B0A100,0x63B0A104,0x63B0A108,0x63B1BDE8,0x63B1BDEC,SLOT,MASK+0xE0,MASK+0xE4)


def run(image):
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == DIGEST
    assert unpack_from("<I", image, SLOT-BASE)[0] == MASK
    pairs = [unpack_from("<hB", image, TABLE-BASE+4*i) for i in range(20)]
    knots, values = zip(*pairs)
    assert all(a < b for a,b in zip(knots,knots[1:])) and list(values) == sorted(values)
    assert (pairs[0],pairs[-1]) == ((-4754,16),(4247,100))

    def expected(x):
        i = bisect_right(knots,x)
        if i in (0,20):
            return values[0 if i==0 else -1],i
        span = knots[i]-knots[i-1]
        numerator = (x-knots[i-1])*(values[i]-values[i-1])
        return values[i-1]+(2*numerator+span)//(2*span),i

    vm = u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages = {page for lo,hi in CODE for page in range(lo&~4095, (hi+4095)&~4095,4096)}
    for page in pages | {TABLE&~4095,SLOT&~4095,MASK&~4095}:
        vm.mem_map(page,4096,u.UC_PROT_READ | (u.UC_PROT_EXEC if page in pages else 0))
        if page != MASK&~4095:
            vm.mem_write(page,image[page-BASE:page-BASE+4096])
    vm.mem_write(MASK+0xE0,pack("<II",0x800,0x52000))
    for page in (STACK&~4095,SRC,OUT):
        vm.mem_map(page,4096,u.UC_PROT_READ | (0 if page==SRC else u.UC_PROT_WRITE))
    vm.mem_write(SRC,pack("<I",SRC+0x100))
    sentinel = bytes([0xA5])*16
    saved = [0x30003000+i*0x101 for i in range(8)]
    for reg,value in zip(REG[4:12],saved):
        vm.reg_write(reg,value)
    vm.reg_write(arm.UC_ARM_REG_SP,STACK)
    events, reads, writes = [], [], []
    window = None

    def block(cpu,pc,size,_):
        assert any(lo <= pc < pc+size <= hi for lo,hi in CODE),(hex(pc),size)

    def report(cpu,pc,size,_):
        x, value, index = probe
        sp = cpu.reg_read(arm.UC_ARM_REG_SP)
        assert tuple(cpu.reg_read(r) for r in REG[:4]) == (1,11,100,0x63F7036F)
        assert sp == STACK-40
        assert unpack("<4I",cpu.mem_read(sp,16)) == (0x63F7038B,x&0xffffffff,value,index)
        events.append(pc)

    def observed(cpu,pc,size,_):
        events.append(pc)

    def memory(cpu,kind,addr,size,value,_):
        if STACK-320 <= addr < addr+size <= STACK:
            return
        if kind == u.UC_MEM_READ:
            if size == 4 and addr in LITERALS:
                return
            if TABLE <= addr < addr+size <= TABLE+80:
                assert (size,(addr-TABLE)%4) in ((2,0),(1,2))
                return
            assert window and (addr,size) in ((SRC,4),(SRC+0x100+window[2],1),(SRC+0x100+window[3],2)),(hex(addr),size)
            reads.append((addr,size))
        else:
            assert window and (addr,size)==(OUT+7,1),(hex(addr),size)
            writes.append(value)

    vm.hook_add(u.UC_HOOK_BLOCK,block)
    vm.hook_add(u.UC_HOOK_CODE,report,begin=LOGGER,end=LOGGER)
    for pc in (0x63DAC88A,0x63B0A0FC):
        vm.hook_add(u.UC_HOOK_CODE,observed,begin=pc,end=pc)
    vm.hook_add(u.UC_HOOK_MEM_READ|u.UC_HOOK_MEM_WRITE,memory)
    counts = Counter()
    results = sha256()
    direct_cases = range(-32768,32768)
    for x in (*direct_cases,-2**31,2**31-1):
        value,index = expected(x)
        probe = (x,value,index)
        events.clear()
        vm.reg_write(REG[0],x&0xffffffff)
        vm.reg_write(arm.UC_ARM_REG_LR,END|1)
        vm.emu_start(ENTRY|1,END,count=640)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==END and vm.reg_read(REG[0])==value
        assert events==[LOGGER,0x63DAC88A,0x63B0A0FC] and vm.reg_read(arm.UC_ARM_REG_SP)==STACK
        assert [vm.reg_read(r) for r in REG[4:12]]==saved
        results.update(pack("<iBB",x,value,index))
        counts["direct_returns"]+=1

    inputs = sorted({-32768,32767,0} | {k+n for k in knots for n in (-1,0,1)})
    for window in WINDOWS:
        start,stop,kind_offset,score_offset = window
        for x in inputs:
            value,index = expected(x)
            probe = (x,value,index)
            for kind in (0,1,2,3,255):
                vm.mem_write(SRC+0x100+kind_offset,bytes([kind]))
                vm.mem_write(SRC+0x100+score_offset,pack("<h",x))
                vm.mem_write(OUT,sentinel)
                vm.reg_write(REG[0],SRC)
                vm.reg_write(REG[5],OUT+4)
                events.clear()
                reads.clear()
                writes.clear()
                vm.emu_start(start|1,stop,count=640)
                assert vm.reg_read(arm.UC_ARM_REG_PC)==stop and vm.reg_read(arm.UC_ARM_REG_SP)==STACK
                valid = kind==2
                assert events==([LOGGER,0x63DAC88A,0x63B0A0FC] if valid else [])
                assert reads==[(SRC,4),(SRC+0x100+kind_offset,1)]+([(SRC+0x100+score_offset,2)] if valid else [])
                final = value if valid else 255
                assert writes==[final] and vm.mem_read(OUT,16)==sentinel[:7]+bytes([final])+sentinel[8:]
                results.update(pack("<IhBB",start,x,kind,final))
                counts["stored_score" if valid else "stored_sentinel"]+=1
    return {"image_sha256":DIGEST,"counts":counts,"result_sha256":results.hexdigest()}


if __name__=="__main__":
    print(json.dumps(run(Path(sys.argv[1]).read_bytes()),indent=2,sort_keys=True))
```

### membership.py

```python
"""Check the existing S9R score row and its five original incoming calls."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, CALLERS, DIGEST, ENTRY, LOGGER

image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==DIGEST
with avcam_shards._connect(Path(sys.argv[2])) as db:
    signals = avcam_shards._signals(db)
    assert signals["meta"]["image_sha256"]==DIGEST and len(signals["functions"])==58_144
    owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
    assert owners.get(ENTRY,"9R")=="9R"
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(136,"code","prologue")]
    calls = db.execute("SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=?",(ENTRY,)).fetchall()
    assert sorted(site for site,_,kind in calls if kind=="bl")==sorted(CALLERS) and len(calls)==5
    assert {(a,b) for a,b,_ in calls if a in CALLERS[-2:]}=={(0x63D9F35A,0x63D9EF0A),(0x63D9F836,0x63D9F3E8)}
    assert db.execute("SELECT 1 FROM string_ref WHERE function_va=? AND string_va=? AND site_va=?",
                      (ENTRY,0x63F7036F,0x63B0A0F0)).fetchone()
for literal,pc,target in ((0x63B0A104,0x63B0A0E6,0x63F7038B),(0x63B0A108,0x63B0A0F0,0x63F7036F)):
    assert (unpack_from("<I",image,literal-BASE)[0]+pc+4)&0xffffffff==target
for addr,string in ((0x63F7038B,b"in:%d, out:%d, table_num:%d"),(0x63F7036F,b"FC/Alg/fc_alg_normalize.cpp")):
    assert image[addr-BASE:addr-BASE+len(string)+1]==string+b"\0"
dis = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site,target in [(site, ENTRY) for site in CALLERS]+[(0x63B0A0F4, LOGGER)]:
    insn, = dis.disasm(image[site-BASE:site-BASE+4],site)
    assert (insn.mnemonic,insn.op_str)==("bl",f"#{target:#x}")
print(json.dumps({"entry":hex(ENTRY),"prior_evidence":"E1860","direct_calls":len(calls),"domain":"9R"}))
```
