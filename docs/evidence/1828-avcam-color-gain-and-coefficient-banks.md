# E1828 — Color gain and coefficient normalization

E0505 describes the shared color-control gain path in a retained-image analysis. This packet verifies ordinary arithmetic in the ILCE-6400 v2.00 packaged ORIL image, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

| Exact Thumb entry | SQLite size | Shard | Proposal |
| --- | ---: | --- | --- |
| `0x63aea624` | 62 | 9R | SPEC_READY for valid level-to-gain arithmetic |
| `0x63d8e19a` | 30 | 9R | SPEC_READY for the original u16 coefficient and s8 delta |
| `0x63d8e1b8` | 154 | 9R | DECOMPILED for normal positive-denominator bank normalization |

The corrected image index contains all three exact prologue entries. The membership verifier checks 11 original BLs and the deterministic 9R assignment in the 58,144-row denominator. The common clamp at `0x63d8e18c` has no exact index entry and receives no credit. No prior exact entry overlap was found in 48 existing ledger and proposal files, the available pending recording, capture and geometry evidence, or local `upstream/pr-225-preflight` at `746f095528e8e540cb17897178f5ced6f80281b1`. E1825's separate console and sensor record names none of these addresses.

## Level-to-gain conversion

The original call at `0x63aeb470` passes a u16 level loaded from its input object's +0x16a and a byte from the companion object's +3. A second ordinary color caller at `0x63aea696` supplies a u16 from +0x46 and a byte from +0x40. For level 0–4,094 and a nonzero flag in r1 the original returns

```
min(511, max(256, 1048320 // (4095 - level)))
```

The original literal at `0x63aea65c` supplies the dividend. The dividend and denominator are used as u32 values, and the unsigned clamp runs before the u16 result narrowing. When r1 equals zero, or the level is exactly 4,095, the function returns 256 directly. The 28 native cases cross 14 levels with both flag values 0 and 1, including both flags at 4,095. The verifier checks one divider call on each active in-range case and zero divider calls on each unity fallback. The declared level domain ends at 4,095. Feature setup remains outside this contract.

## Signed delta applied to a u16 coefficient

The caller at `0x63ac927c` loads the coefficient with LDRH and the delta with LDRSB. An independent original call at `0x63ac9afc` also targets the exact routine. For u16 `v` in r0 and sign-extended s8 `d` in r1, the result is

```
min(65535, (v * (256 + d) + 128) // 256)
```

The 72 cases test reductions, amplification, neutral delta and saturation. There are 26 reduced results, five saturated results and 15 exact half ties. The tie handling is upward for this nonnegative product. The product plus the rounding bias fits in u32 across these domains. The original clamps the shifted value before narrowing to u16. Both gain routines return through LR with no non-stack writes.

## Three-component bank normalization

The ordinary caller at `0x63ac9422` derives both source pointers from its parameter object and supplies a third pointer as the output. The native routine at `0x63d8e1b8` receives two aligned read-only 48-byte banks and a disjoint writable 48-byte output buffer. Each bank holds 24 u16 values, viewed as eight groups of three. The shared denominator is the source word at byte offset +0x26, which is also source index 19. The first normalization uses three reference halfwords from the second bank at +0x24, +0x26 and +0x28, also indices 18–20. The formula on the tested domain is

```
factor[c] = ((65536 * divisor[18 + c]) // source[19] + 1) // 2
output[i] = min(65535, (source[i] * factor[i % 3]) // divisor[i])
```

The input banks have positive divisors, and each coefficient product fits the native u32 word. The original MUL keeps only the low 32 bits. The contract requires the entire mathematical product to fit, so that step preserves its value. The final saturation is applied before each u16 store. The replay gives these shared slots their true overlapping numerical roles. All 24 fixtures execute both native division stages, compare the 576 ordered halfword stores and verify untouched neighboring bytes. There are 336 saturated outputs and 15 odd first-stage quotients exercising the upward adjustment. All 24 calls also leave the last stored coefficient in r0. This is an incidental native register observation with no claimed caller use. The bank input domain and grade are unchanged from the first replay. The zero-denominator branch and the meaning of each coefficient bank in processed image output remain open.

## Reproduction

Use Unicorn 2.1.4 and Capstone 5.0.7. The first script needs only the supplied image and Unicorn. The membership script also uses the repository index tools.

```sh
image=firmware/extracted_ILCE6400V200/firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
python replay.py "$image" > receipt.json
python replay.py "$image" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -m tools.research.avcam_indexer build "$image" --out artifacts/analysis/color-gain-index
PYTHONPATH=. python membership.py "$image" artifacts/analysis/color-gain-index/avcam_map.sqlite docs/avcam-map/setting-functions.jsonl
```

The replay starts in Thumb state and enforces allowed execution, reads and destination writes. The original routines must reach the LR sentinel with SP restored. Fixture pages are non-executable and no external service is called or simulated. An early level fixture set lacked the unity case, which was caught by the coverage assertion after its value checks passed. The expanded fixture includes level zero and verifies all stated unity fallbacks. Repeated receipts match byte-for-byte, with SHA-256 `e75ca7a26ee5e838985f4e77a4717962a966063d07b7626bd8e0d0e127fb9c0c`.

### replay.py

```python
"""Replay native CC gain and channel normalization arithmetic."""
from hashlib import sha256
from itertools import chain, product
import json
from pathlib import Path
from struct import pack, unpack_from
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE=0x635c6000
SHA="90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
if not __debug__:
    raise RuntimeError("Run without -O so replay assertions remain enabled")
DATA=Path(sys.argv[1]).read_bytes()
assert len(DATA)==16_674_456 and sha256(DATA).hexdigest()==SHA
RET,STACK,A,B,DEST=(0x10000000+i*4096 for i in range(5))
SP=STACK+0x800
REGS=[getattr(arm,f"UC_ARM_REG_R{i}") for i in range(13)]

def orig(address,size):
    return DATA[address-BASE:address-BASE+size]


def replay(entry,regs,code,readonly=(),scratch=(),original=(),staged=(),limit=128,
           stop=RET,calls=(),stack_bytes=None):
    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    pages={}
    writes=[]
    observed=[]
    pcs=[]
    ended=[]
    faults=[]

    def map_range(lo,hi,perm,native=False):
        for page in range(lo&~4095,(hi+4095)&~4095,4096):
            if page in pages:
                assert pages[page]&perm==perm
                continue
            vm.mem_map(page,4096,perm)
            pages[page]=perm
            if native:
                vm.mem_write(page,orig(page,4096))

    for lo,hi in code:
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_EXEC,True)
    for lo,hi in original:
        map_range(lo,hi,u.UC_PROT_READ,True)
    for lo,hi in (*scratch,(STACK,STACK+4096)):
        map_range(lo,hi,u.UC_PROT_READ|u.UC_PROT_WRITE)
    for lo,hi in readonly:
        map_range(lo,hi,u.UC_PROT_READ)
    for address,data in staged:
        vm.mem_write(address,bytes(data))
    for index,value in regs.items():
        vm.reg_write(REGS[index],value&0xffffffff)
    vm.reg_write(arm.UC_ARM_REG_SP,SP)
    vm.reg_write(arm.UC_ARM_REG_LR,RET|1)

    def instruction(machine,pc,n,_):
        if pc==stop:
            ended.append(pc)
            vm.emu_stop()
            return
        assert any(lo<=pc<pc+n<=hi for lo,hi in code),(hex(entry),hex(pc))
        pcs.append(pc)
        if pc in calls:
            observed.append((pc,tuple(vm.reg_read(reg) for reg in REGS[:4])))

    def memory(machine,kind,addr,n,value,_):
        if STACK<=addr<addr+n<=STACK+4096 and not any(
                lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly)):
            if stack_bytes is not None:
                assert SP-stack_bytes<=addr<addr+n<=SP, (hex(entry),hex(addr),n)
            return
        if kind==u.UC_MEM_READ:
            assert any(lo<=addr<addr+n<=hi for lo,hi in (*scratch,*readonly,*original,*code)),(
                hex(entry),hex(addr),n,hex(vm.reg_read(arm.UC_ARM_REG_PC)))
        else:
            assert any(lo<=addr<addr+n<=hi for lo,hi in scratch)
            writes.append((addr,n,value&((1<<(n*8))-1)))

    def invalid(machine,kind,addr,n,value,_):
        if kind==u.UC_MEM_FETCH_UNMAPPED and addr==stop:
            ended.append(addr)
        else:
            faults.append((kind,hex(addr),hex(vm.reg_read(arm.UC_ARM_REG_PC))))
        return False

    vm.hook_add(u.UC_HOOK_CODE,instruction)
    vm.hook_add(u.UC_HOOK_MEM_WRITE|u.UC_HOOK_MEM_READ,memory)
    vm.hook_add(u.UC_HOOK_MEM_INVALID,invalid)
    try:
        vm.emu_start(entry|1,0,count=limit)
    except u.UcError as error:
        assert error.errno==u.UC_ERR_FETCH_UNMAPPED and not faults, (error,faults)
    assert ended==[stop]
    if stack_bytes is not None:
        assert vm.reg_read(arm.UC_ARM_REG_SP)==SP
    return vm.reg_read(REGS[0]),writes,observed,pcs,[bytes(vm.mem_read(lo,hi-lo)) for lo,hi in scratch], tuple(vm.reg_read(reg) for reg in REGS)


LEVEL=0x63aea624
SCALE=0x63d8e19a
BANK=0x63d8e1b8
CLAMP=(0x63d8e18c,0x63d8e19a)
DIVIDE=(0x635d9b28,0x635da034)


def level_gain():
    assert unpack_from("<I",DATA,0x63aea65c-BASE)[0]==0xfff00
    outputs=[]
    levels=(0,64,128,257,512,719,1024,1630,2048,2060,2971,3500,4000,4095)
    for level,flag in product(levels,(0,1)):
        expected=256 if not flag or level==4095 else min(511,max(256,1048320//(4095-level)))
        val,w,calls,_,_,_=replay(LEVEL,{0:level,1:flag},((LEVEL,0x63aea65c),CLAMP,DIVIDE),
            original=((0x63aea65c,0x63aea660),),limit=140,stack_bytes=48,calls=(DIVIDE[0],))
        assert val==expected and not w
        assert len(calls)==int(flag!=0 and level<4095)
        outputs.append({"level":level,"flag":flag,"gain":val})
    gains={row["gain"] for row in outputs}
    assert min(gains)==256 and max(gains)==511 and len(gains)>5
    assert [row["gain"] for row in outputs if row["level"]==4095]==[256,256]
    return {"cases":len(outputs),"zero_flag":len(levels),"upper_endpoint":2,"gains":outputs}


def q8_delta():
    summary={"cases":0,"negative_changes":0,"saturated":0,"half_ties":0}
    for value,delta in product((128,257,384,799,1025,4096,32768,50003,65535),
                               (-128,-33,-1,0,1,23,64,127)):
        numerator=value*(256+delta)
        assert 0<=numerator+128<=0xffffffff
        scalar=(numerator+128)//256
        expected=min(65535,scalar)
        val,w,_,_,_,_=replay(SCALE,{0:value,1:delta},((SCALE,0x63d8e1b8),CLAMP),stack_bytes=16)
        assert val==expected and not w
        summary["cases"]+=1
        summary["negative_changes"]+=expected<value
        summary["saturated"]+=scalar>65535
        summary["half_ties"]+=numerator%256==128
    assert all(summary.values())
    return summary


def normalize_bank():
    summary={"cases":0,"halfword_stores":0,"saturated":0,"odd_channel_ratios":0,"final_r0_matches":0}
    for denominator,refs,pattern in product((512,997,1351,2048),
            ((612,1351,1759),(1400,301,771)),(0,1,2)):
        source=[1024+i*73 if pattern==0 else 129+i*34 if pattern==1 else 8192+i*211
                for i in range(24)]
        divisor=[21+i*9 if pattern==0 else 967+i*23 if pattern==1 else 320+i*137
                 for i in range(24)]
        # The denominator and the three reference words occupy slots also used by the loop.
        source[19]=denominator
        divisor[18:21]=refs
        scaled=[(r*65536)//denominator for r in refs]
        factors=[(q+1)//2 for q in scaled]
        wide=[]
        for i,coefficient in enumerate(source):
            product_=coefficient*factors[i%3]
            assert 0<=product_<=0xffffffff and divisor[i]>0
            wide.append(product_//divisor[i])
        expected=[min(x,65535) for x in wide]
        returned,writes,_,_,(data,),_=replay(BANK,{0:A,1:B,2:DEST},((BANK,0x63d8e24a),CLAMP,DIVIDE),
            readonly=((A,A+48),(B,B+48)),scratch=((DEST,DEST+52),),
            staged=((A,pack("<24H",*source)),(B,pack("<24H",*divisor)),(DEST,b"\xa5"*52)),
            limit=7000,stack_bytes=128)
        assert data==pack("<24H",*expected)+b"\xa5"*4
        assert writes==[(DEST+2*i,2,z) for i,z in enumerate(expected)]
        assert returned==expected[-1]
        summary["cases"]+=1
        summary["halfword_stores"]+=len(writes)
        summary["saturated"]+=sum(x>65535 for x in wide)
        summary["odd_channel_ratios"]+=sum(q%2 for q in scaled)
        summary["final_r0_matches"]+=1
    assert all(summary.values())
    return summary


if __name__=="__main__":
    print(json.dumps({"image_sha256":SHA,"level_gain":level_gain(),"delta_gain":q8_delta(),
                      "normalize_bank":normalize_bank()},indent=2))
```

### membership.py

```python
"""Verify true entries, direct calls, and deterministic function shard."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE = 0x635c6000
if not __debug__:
    raise RuntimeError("Run without -O so membership assertions remain enabled")
image = Path(sys.argv[1]).read_bytes()
assert len(image) == 16_674_456 and sha256(image).hexdigest() == IMAGE_SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri() + "?mode=ro", uri=True)
data = avcam_shards._signals(db)
assert data["meta"]["image_sha256"] == IMAGE_SHA and len(data["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(data), data)

entries = {0x63aea624: 62, 0x63d8e19a: 30, 0x63d8e1b8: 154}
calls = {
    0x63aea696: 0x63aea624, 0x63aeb470: 0x63aea624,
    0x63ac927c: 0x63d8e19a, 0x63ac9afc: 0x63d8e19a,
    0x63ac9422: 0x63d8e1b8, 0x63ac951e: 0x63d8e1b8,
    0x63aca500: 0x63d8e1b8, 0x63aca5d2: 0x63d8e1b8,
    0x63aea648: 0x63d8e18c, 0x63d8e1b0: 0x63d8e18c, 0x63d8e20a: 0x63d8e18c,
}
disasm = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
for site, target in calls.items():
    (insn,) = disasm.disasm(image[site - BASE:site - BASE + 4], site)
    assert (insn.mnemonic, insn.op_str) == ("bl", f"#{target:#x}")
    assert db.execute("SELECT callee_va, kind FROM call_edge WHERE site_va=?",
                      (site,)).fetchone() == (target, "bl")
for va, size in entries.items():
    assert db.execute("SELECT size,region,origins FROM function WHERE va=?",
                      (va,)).fetchone() == (size, "code", "prologue")
    assert owners.get(va, "9R") == "9R"
assert all(va not in data["functions"] for va in (0x63d8e18c,))
for ledger in sys.argv[3:]:
    content = Path(ledger).read_text().lower()
    assert all(f"{va:08x}" not in content and str(va) not in content for va in entries), ledger
print(json.dumps({"denominator": 58_144, "functions": {
    hex(va): {"size": size, "domain": owners.get(va, "9R")} for va, size in entries.items()},
    "verified_direct_calls": {hex(site): hex(target) for site, target in calls.items()},
    "overlap_ledgers_checked": len(sys.argv[3:])}, indent=2))
```
