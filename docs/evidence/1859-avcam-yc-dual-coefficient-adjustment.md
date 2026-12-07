# E1859 — YC dual-coefficient adjustment

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Exact Thumb entry `0x63998370` is a unique 148-byte S9R prologue row. The original `CalcCoring` caller at `0x6399e6ac` references its named format at `0x63f2a378` and invokes this helper at BL `0x6399e6f4`. The earlier coring slice begins at `0x6399e726`, after this call. E1840 separately establishes the reusable bracket helper `0x63d40d20`. Neither that helper nor the downstream byte interpolator receives credit here.

Incoming r0 and r1 point to separate writable aligned unsigned halfwords. Incoming r2 points to an aligned read-only record. It supplies a u32 selector at +4, a gate byte at +0x78, and an unsigned halfword lookup key at +0x94. The original makes no output access when the gate byte is outside 32–35. When the gate is in this range, the native GOT word `0x645a9af4` supplies the calibration RAM base `0x644248a8`. The helper selects one row of four u16 knots and four u8 ordinates.

| Selector | Knot offset | Ordinate offset |
| --- | ---: | ---: |
| 9 | +0xce | +0x980 |
| 11 or 12 | +0x146 | +0x988 |
| Other | +0 | +0x984 |

For the admitted strictly monotonic four-knot rows, the original selects the nearest endpoint ordinate outside the knot range. Inside a bracket, it adds the nearest integer adjustment to the lower-coordinate ordinate. For adjacent knots `k0 < k1` with respective ordinates `v0,v1`, the adjustment is `round_away_at_ties((v1-v0)*(key-k0)/(k1-k0))`. This rounds ties away from zero in the signed adjustment, before adding v0. Ascending and descending row order are both admitted. The original adds the resulting byte to both original output halfwords and stores their low 16 bits, first r0's destination and then r1's. Treat the memory fields as the contract and the surviving r0 register as scratch. The tested invocation uses disjoint records and a private aligned stack.

The lookup tables are staged at the original RAM address. The packaged table bytes do not establish the runtime calibration values. The oracle and fixtures distinguish all three bank selections, gate endpoints, lookup endpoints and fractional interpolation in both directions. They include exact positive and negative half-ties and output wrap. In 1,176 full native returns, 392 cases bypass both output writes. The active cases verify all nested original gate, bracket and interpolation calls, their selection arguments, ordered two-halfword writes, neighboring bytes and restored SP.

Run with Python and Unicorn 2.1.4. The independent membership check uses Capstone 5.0.7 and the corrected project index with xrefs. Extra ledger arguments are checked for exact address overlap.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S9R_residue.json
```

The two receipts match SHA-256 `86ea638bbf4f986bffdf3490ba905cec31d4333db684476534b30c3c09211d13`. Membership verified the original entry and call, and checked 65 ledger inputs. SPEC_READY applies to the scoped local coefficient addition using populated strictly monotonic calibration rows. Runtime table initialization, calibration interpretation and physical color response remain open.

### verify.py

```python
"""Replay the original YC gated dual-coefficient byte-curve adjustment."""
from hashlib import sha256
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
           stop=RET,calls=(),stack_bytes=None,caller_stack_word=False):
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
        if caller_stack_word and kind==u.UC_MEM_READ and (addr,n)==(SP,4):
            return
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


from itertools import product

ENTRY = 0x63998370
GOT, TABLE = 0x645a9af4, 0x644248a8
INIT, GATE, BRACKET, INTERP = 0x63d40d10, 0x63d419f2, 0x63d40d20, 0x639488e8
RANGES = ((ENTRY,0x639983fc),(INIT,0x63d40d20),(GATE,0x63d41a00),
          (BRACKET,0x63d40daa),(INTERP,0x6394896e),(0x6394897a,0x63948980),
          (0x635d9da0,0x635da034))
BANKS = ((0,0x984),(0xce,0x980),(0x146,0x988))
CALIBRATION = (((0,100,300,650),(2,31,9,251)),
               ((650,300,100,0),(247,17,85,4)),
               ((10,30,70,130),(13,12,45,90)))


def interpolate(knots, values, key):
    pairs = sorted(zip(knots,values))
    if key <= pairs[0][0]:
        return pairs[0][1]
    if key >= pairs[-1][0]:
        return pairs[-1][1]
    for (low,a),(high,b) in zip(pairs,pairs[1:]):
        if low <= key <= high:
            delta = (b-a)*(key-low)
            quotient, rem = divmod(abs(delta),high-low)
            rounded = quotient + (2*rem >= high-low)
            return a + (rounded if delta>=0 else -rounded)
    raise AssertionError(key)


def main():
    def word(va):
        return unpack_from("<I",orig(va,4))[0]
    assert (0x6399838c+word(0x639983fc)+word(0x63998400))&0xffffffff==GOT
    assert word(GOT)==TABLE
    staged_tables = []
    for (koff,voff),(knots,values) in zip(BANKS,CALIBRATION):
        staged_tables.extend(((TABLE+koff,pack("<4H",*knots)),(TABLE+voff,bytes(values))))
    probes = list(product((0,8,9,10,11,12,13), (31,32,33,34,35,36),
                          (0,10,20,29,30,50,51,70,100,150,200,300,650,651),
                          ((23,101),(65530,65535))))
    cases = []
    for selector,gate,key,(old0,old1) in probes:
        bank = 1 if selector==9 else 2 if selector in (11,12) else 0
        active = 32 <= gate <= 35
        amount = interpolate(*CALIBRATION[bank],key) if active else 0
        r0,r1=A+4,DEST+4
        pattern=b"\xa5"*4
        fixtures = [*staged_tables,(B+4,pack("<I",selector)),(B+0x78,bytes((gate,))),
                    (B+0x94,pack("<H",key))]
        expected0,expected1 = (old0+amount)&65535,(old1+amount)&65535
        _,writes,calls,pcs,outputs,_=replay(ENTRY,{0:r0,1:r1,2:B},RANGES,
            readonly=tuple((addr,addr+len(v)) for addr,v in fixtures),
            scratch=((A,A+10),(DEST,DEST+10)),original=((0x639983fc,0x63998404),(GOT,GOT+4)),
            staged=(*fixtures,(A,pattern+pack("<H",old0)+pattern),(DEST,pattern+pack("<H",old1)+pattern)),
            calls=(GATE,BRACKET,INTERP),stack_bytes=96,limit=1000)
        assert pcs[-1]==0x639983fa
        assert outputs==[pattern+pack("<H",expected0)+pattern,pattern+pack("<H",expected1)+pattern]
        assert writes==([(r0,2,expected0),(r1,2,expected1)] if active else [])
        assert [pc for pc,_ in calls]==([GATE,BRACKET,INTERP] if active else [GATE])
        if active:
            assert calls[1][1][1:3]==(TABLE+BANKS[bank][0],key)
            assert calls[2][1][1]==TABLE+BANKS[bank][1]
        cases.append([selector,gate,key,old0,old1,bank if active else None,amount,expected0,expected1])
    print(json.dumps({"image_sha256":SHA,"entry":hex(ENTRY),"cases":cases}))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify the exact YC adjustment row and original caller."""
from hashlib import sha256
import json
from pathlib import Path
from struct import unpack_from
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
BASE, ENTRY, CALL, PARENT = 0x635c6000, 0x63998370, 0x6399e6f4, 0x6399e6ac
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
signals = avcam_shards._signals(db)
assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58_144
owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
assert owners.get(ENTRY,"9R") == "9R"
assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(148,"code","prologue")]
assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(CALL,)).fetchall()==[(PARENT,ENTRY,"bl")]
insn, = Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[CALL-BASE:CALL-BASE+4],CALL)
assert (insn.mnemonic,insn.op_str)==("bl",f"#{ENTRY:#x}")
load, add = 0x6399e71c, 0x6399e720
asm = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
ldr = next(asm.disasm(image[load-BASE:load-BASE+4],load))
assert ldr.mnemonic == "ldr" and ldr.op_str.startswith("r0, [pc, #")
assert next(asm.disasm(image[add-BASE:add-BASE+2],add)).op_str == "r0, pc"
pool = ((load+4)&~3)+int(ldr.op_str.split("#")[1].rstrip("]"),0)
delta, = unpack_from("<I",image,pool-BASE)
parent_label = ((delta+add+4)&0xffffffff)-BASE
assert parent_label+BASE == 0x63f2a378
assert image[parent_label:].split(bytes(1),1)[0] == b"YC: CalcCoring: ApiIdx = 0x%x"
for path in sys.argv[3:]:
    ledger = Path(path).read_text().lower()
    assert f"{ENTRY:08x}" not in ledger and str(ENTRY) not in ledger,path
print(json.dumps({"denominator":58144,"row":[hex(ENTRY),148,"9R"],"call":hex(CALL),
                  "checked_ledgers":len(sys.argv[3:])},indent=2))
```
