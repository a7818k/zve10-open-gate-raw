# E2397 — Native EC gamma bank and logarithm lookups

Two original photographic numeric workers have distinct S9R index rows. E2318 exercised the first as the mode-three child of its gamma-bank publisher. E2317 exercised the second while calculating the intermediate log-domain value for the EC tone curve. Those records credit their parents. This packet calls both workers at the true entry and verifies their complete independent returns.

| Corrected index key | Indexed bytes | True Thumb entry | Native BL sites |
| --- | ---: | --- | --- |
| `0x63ba812a` | 46 | `0x63ba8124` | `0x63ba9a50` in `0x63ba95b4`, `0x63ba9b4e` in `0x63ba9b08` |
| `0x63ba80da` | 80 | `0x63ba80d8` | `0x63ba89b0` and `0x63ba8a64` in `0x63ba88b8` |

The bank entry's pre-prologue instructions load the first PC-relative literal and form the pointer-table index. The log entry initializes the shift count before its indexed PUSH. Both true entry addresses are absent from the fixed index as separate rows, and no original BL targets either prologue independently. Each key counts once.

## Four-coefficient bank publication

Both callers supply selector bytes from original work-record offsets +0x639 and +0x636. The helper resolves the stock GOT slot `0x645a83b0` and reads the curve pointer from `0x64564ec8 + 4 × (2 × r0 + r1)`. It reads the four u16 fields at curve +0x1a4, +0x1a8, +0x1ac and +0x1b0 and stores them at output +0, +2, +4 and +6. It returns with the original r0 selector word still present.

The verified selector pairs are r0 in {0, 1, 3, 4, 5, 6, 7, 8} and r1 in {0, 1}. Those are all 16 nonnull slots within the first nine packaged pairs. The two entries for r0=2 are null and remain outside the replay. Later selector pairs and the caller's complete admitted domain remain open. Two halfword-aligned destinations check exact stores and surrounding canaries. The typed fixtures replace only the selected curve's four halfwords in the private VM, keep the original pointer table and source pointer intact, and restore the packaged values after each case. This establishes width, order and widening behavior even when several packaged values coincide. No producer or color meaning is assigned to particular selectors.

## Normalized log lookup

The native helper normalizes the low 12 bits of r0 by left-shifting until bit 11 is set or eleven shifts have occurred. It reads two consecutive entries from the original 129-halfword table at `0x63e75afe`. The table is nondecreasing and starts at 0 and ends at 1024.

For a low-12-bit input `x`, define `p = max(0, bit_length(x) − 1)` and `n = x << (11 − p)`. The low eleven bits of n give table index `i` and fraction `f` by division by 16. The verified result is

```text
1024*p + table[i] + floor(((table[i+1] - table[i])*f + 8)/16)
```

Zero returns zero. The largest low-12-bit input 4095 returns 12288, matching E2317's exact ceiling. Bits above bit 11 cannot affect the normalization stop bit or the two masked lookup fields. The exhaustive u16 run and three additional high-word patterns preserve this periodicity. The verifier checks every u32 literal and u16 table read in order. Both original conditional exits are observed in both directions.

## Reproduction

Save the executable fence as `verify.py`. Run with Python assertions, Capstone 5.0.7 and Unicorn 2.1.4 from the repository root, using the corrected 58,144-entry SQLite index. Both independent stock ILCE-6400 2.00 extracts contain 16,674,456 bytes with base `0x635c6000` and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
ORIL_PATH=firmware.tar_unpacked/0700_part_image/dev/nflasha3_unpacked/av-cam.bin
IMAGE_A="firmware/extracted_ILCE6400V200/$ORIL_PATH"
IMAGE_B="firmware/recheck-goal20-ILCE6400V200/$ORIL_PATH"
INDEX=artifacts/analysis/goal60-r144-index/current/avcam_map.sqlite
VERIFIER=/path/to/saved/verify.py
RECEIPTS=$(mktemp -d)

PYTHONPATH=. python3 -B "$VERIFIER" "$INDEX" "$IMAGE_A" > "$RECEIPTS/image-a.json"
PYTHONPATH=. python3 -B "$VERIFIER" "$INDEX" "$IMAGE_B" > "$RECEIPTS/image-b.json"
cmp "$RECEIPTS/image-a.json" "$RECEIPTS/image-b.json"
```

Each image reproduces 32 packaged bank returns, 96 typed bank returns and 77,824 log returns. The log corpus covers all 128 interpolation intervals and the full u16 input domain. The two routines cover all 16 and 28 local instruction addresses, respectively. The verifier checks the four original BL encodings, exact ordered bank reads/writes, stack preservation and native returns. Each run has an instruction cap of 180 and an allowlist restricted to the native routine being tested. The byte-identical JSON receipts have SHA-256 `4fc6d46e210b09ae4bfb01115b6947a2c0dd99611e3ad1099fec66f942cf1a79`; rolling case/result digest is `2dc753776e0ffb2b5145cc298b1d01fd4cfba3b13478e4910be2da0606ee57ae`.

## Grade and overlap

Neither exact index key nor actual-entry alias has a grade row on upstream `4c855a4330ab3b86da7a35988d92831e57c91373` or local baseline `8bf2003f9c4797125703a1af920a383d1a83b594`. The E2317 and E2318 citations identify the helpers as support and leave both rows uncredited. The open-patch audit through #855 found no exact lookup key or true entry.

The independent returns support two S9R `UNMAPPED → SPEC_READY` transitions, one for each indexed key, for the stated local contracts. The function inventory stays fixed. This record adds no parent or tag grade changes. Physical image effects and the upstream origin of calibration values remain open.

## Executable verifier

```python
"""Verify stock EC gamma bank publication and log lookup entry aliases."""
from collections import Counter
import hashlib
from itertools import product
import json
from pathlib import Path
import sqlite3
import struct
import sys

import capstone
import unicorn as u
from unicorn import arm_const as a

BASE,SIZE = 0x635C6000,16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BANK,LOG=0x63BA8124,0x63BA80D8
BANK_KEY,LOG_KEY=0x63BA812A,0x63BA80DA
BANK_END,LOG_END=0x63BA8150,0x63BA811E
BANK_SLOT,BANK_TABLE,LOG_TABLE=0x645A83B0,0x64564EC8,0x63E75AFE
FIELDS=(0x1A4,0x1A8,0x1AC,0x1B0)
DATA,SP,STOP=0x23400000,0x23401700,0x24000000
REGS=tuple(getattr(a,f"UC_ARM_REG_R{i}") for i in range(12))
SAVED=tuple(0x62630000+i for i in range(8))
PRESENT=(0,1,2,3,6,7,8,9,10,11,12,13,14,15,16,17)
TYPED=((0,0x7fff,0x8000,0xffff),(0x1122,0x3344,0x5566,0x7788),
       (0xffff,0,0x8001,0x7ffe))
CALLS={
    BANK:((0x63BA9A50,0x63BA95B4),(0x63BA9B4E,0x63BA9B08)),
    LOG:((0x63BA89B0,0x63BA88B8),(0x63BA8A64,0x63BA88B8)),
}


def log_oracle(x,table):
    key=x&0xfff
    power=max(0,key.bit_length()-1)
    normalized=key<<(11-power)
    cell,fraction=divmod(normalized&0x7ff,16)
    delta=table[cell+1]-table[cell]
    value=1024*power+table[cell]+(delta*fraction+8)//16
    return value,cell


def check(path):
    image=path.read_bytes()
    assert len(image)==SIZE and hashlib.sha256(image).hexdigest()==SHA
    md=capstone.Cs(capstone.CS_ARCH_ARM,capstone.CS_MODE_THUMB)
    def word(p):
        return struct.unpack_from("<I",image,p-BASE)[0]
    def half(p):
        return struct.unpack_from("<H",image,p-BASE)[0]
    def body(start,end):
        insns=list(md.disasm(image[start-BASE:end-BASE],start))
        assert insns[-1].address+insns[-1].size==end
        return {i.address for i in insns}
    decoded={BANK:body(BANK,BANK_END),LOG:body(LOG,LOG_END)}
    for target,callers in CALLS.items():
        for site,_owner in callers:
            insn,=md.disasm(image[site-BASE:site-BASE+4],site)
            assert insn.mnemonic=="bl" and int(insn.op_str[1:],16)==target
    assert word(0x63BA8150)+0x63BA8130+word(0x63BA8154)==BANK_SLOT
    assert word(BANK_SLOT)==BANK_TABLE
    assert word(0x63BA8120)+0x63BA8100==LOG_TABLE
    pointers=[word(BANK_TABLE+4*i) for i in range(18)]
    assert tuple(i for i,p in enumerate(pointers) if p)==PRESENT
    assert len({pointers[i] for i in PRESENT})==len(PRESENT)
    assert all(BASE<=pointers[i]<=BASE+SIZE-0x1b2 and pointers[i]%4==0 for i in PRESENT)
    curve=tuple(half(LOG_TABLE+2*i) for i in range(129))
    assert curve[0]==0 and curve[-1]==1024 and all(a<=b for a,b in zip(curve,curve[1:]))

    vm=u.Uc(u.UC_ARCH_ARM,u.UC_MODE_THUMB)
    vm.mem_map(BASE,(SIZE+4095)&~4095,u.UC_PROT_READ|u.UC_PROT_EXEC)
    vm.mem_write(BASE,image)
    vm.mem_map(DATA,8192,u.UC_PROT_READ|u.UC_PROT_WRITE)
    vm.mem_map(STOP,4096,u.UC_PROT_READ|u.UC_PROT_EXEC)
    pristine=vm.context_save()
    active=BANK
    pcs,reads,writes=[],[],[]
    def code(_cpu,pc,_size,_data):
        assert pc in decoded[active],hex(pc)
        pcs.append(pc)
    def read(_cpu,_access,addr,size,_val,_data):
        if not SP-8<=addr<addr+size<=SP:
            reads.append((addr,size))
    def write(_cpu,_access,addr,size,val,_data):
        if not SP-8<=addr<addr+size<=SP:
            writes.append((addr,size,val&((1<<(size*8))-1)))
    vm.hook_add(u.UC_HOOK_CODE,code)
    vm.hook_add(u.UC_HOOK_MEM_READ,read)
    vm.hook_add(u.UC_HOOK_MEM_WRITE,write)
    visits={BANK:set(),LOG:set()}
    edges=set()
    result=Counter()
    digest=hashlib.sha256()

    def run(entry,args):
        nonlocal active
        active=entry
        vm.context_restore(pristine)
        for seq in (pcs,reads,writes):
            seq.clear()
        for reg,val in zip(REGS,args):
            vm.reg_write(reg,val)
        for reg,val in zip(REGS[4:],SAVED):
            vm.reg_write(reg,val)
        vm.reg_write(a.UC_ARM_REG_SP,SP)
        vm.reg_write(a.UC_ARM_REG_LR,STOP|1)
        vm.emu_start(entry|1,STOP,count=180)
        assert vm.reg_read(a.UC_ARM_REG_PC)==STOP and vm.reg_read(a.UC_ARM_REG_SP)==SP
        assert tuple(vm.reg_read(reg) for reg in REGS[4:])==SAVED
        visits[entry].update(pcs)
        if entry==LOG:
            edges.update(zip(pcs,pcs[1:]))
        return vm.reg_read(REGS[0])

    for i,patterns,offset in product(PRESENT,range(4),(0x100,0x212)):
        ptr=pointers[i]
        stock=tuple(half(ptr+d) for d in FIELDS)
        want=stock if patterns==0 else TYPED[patterns-1]
        left,right=divmod(i,2)
        dest=DATA+offset
        before=bytearray(b"\xa5"*4096)
        vm.mem_write(DATA,bytes(before))
        # A private data fixture at the same VM address leaves original lookup code
        # and pointer table intact. Restore the packaged halfwords after each run.
        try:
            for d,v in zip(FIELDS,want):
                vm.mem_write(ptr+d,struct.pack("<H",v))
            assert run(BANK,(left,right,dest))==left
            read_expected=[(0x63BA8150,4),(0x63BA8154,4),(BANK_SLOT,4),(BANK_TABLE+4*i,4)]
            read_expected.extend((ptr+d,2) for d in FIELDS)
            assert reads==read_expected
            assert writes==[(dest+2*k,2,v) for k,v in enumerate(want)]
            before[offset:offset+8]=struct.pack("<4H",*want)
            assert bytes(vm.mem_read(DATA,4096))==before
        finally:
            for d,v in zip(FIELDS,stock):
                vm.mem_write(ptr+d,struct.pack("<H",v))
        result["stock_bank" if patterns==0 else "typed_bank"]+=1
        digest.update(struct.pack("<III4H",i,patterns,offset,*want))

    indices=set()
    log_inputs=list(range(65536))
    log_inputs.extend(prefix|i for prefix in (0x10000,0x80000000,0xfffff000) for i in range(4096))
    for x in log_inputs:
        want,cell=log_oracle(x,curve)
        assert run(LOG,(x,))==want
        assert reads==[(0x63BA8120,4),(LOG_TABLE+2*cell,2),(LOG_TABLE+2*(cell+1),2)]
        assert not writes
        indices.add(cell)
        result["log_returns"]+=1
        digest.update(struct.pack("<IHH",x,want,cell))
    assert visits==decoded and indices==set(range(128))
    for pc,targets in ((0x63BA80E0,{0x63BA80E2,0x63BA80F0}),(0x63BA80E4,{0x63BA80E6,0x63BA80F0})):
        assert {other for source,other in edges if source==pc}==targets
    return dict(image_sha256=SHA,capstone=capstone.__version__,unicorn=u.__version__,
                bank_pcs=len(visits[BANK]),log_pcs=len(visits[LOG]),curve_cells=len(indices),
                cases=dict(result),replay_sha256=digest.hexdigest())


def main():
    index,path=map(Path,sys.argv[1:])
    with sqlite3.connect(index.resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone()==(58144,)
        assert db.execute("select value from meta where key='image_sha256'").fetchone()==(SHA,)
        for key,entry,size in ((BANK_KEY,BANK,46),(LOG_KEY,LOG,80)):
            assert db.execute("select size,region,origins from function where va=?",(key,)).fetchone()==(
                size,"code","prologue")
            assert db.execute("select 1 from function where va=?",(entry,)).fetchone() is None
            assert tuple(db.execute(
                "select site_va,caller_va from call_edge where callee_va=? order by site_va",(entry,)
                ).fetchall())==CALLS[entry]
            assert not db.execute("select 1 from call_edge where callee_va=?",(key,)).fetchall()
    print(json.dumps(check(path),indent=2))


if __name__=="__main__":
    main()
```
