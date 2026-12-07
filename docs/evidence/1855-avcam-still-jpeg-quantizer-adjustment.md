# E1855 — Still-JPEG quantizer adjustment

The source is the packaged ILCE-6400 v2.00 ORIL, 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The exact original entry `0x63a834a8` has one 308-byte S2D prologue row in the 58,144-function index. Original BL `0x63a8361a` reaches it. E0787 identifies the routine through the still-JPEG RATECONTROL report containing `size`, `tsize`, `minf`, `maxf` and `qscl`, and credits that tag. E1836 and the separate SFRA attribution reuse the option report windows. This packet independently observes numerical operations in the quantizer step and proposes function credit only.

The replay starts at `0x63a834d2` after earlier live-input selection. Incoming r4 addresses a writable numerical state record, r5 holds the existing measured size, r0 and r8 hold positive target-size factors, and r6/r7 hold the current quantizer byte. The original loads a u8 divisor at +0x2b and calls the native signed divider with numerator `2*r0*r8`. The tested positive inputs avoid overflow and produce target `T` by truncation toward zero. The provenance and permitted ranges of the staged factors remain open.

For the staged, nonwrapping inputs, the original computes thresholds as `floor(T*factor/128)`. It compares measured size strictly greater than the three upper thresholds in order from factor bytes +0x24c, +0x24d and +0x24e. It caps the first threshold at `[state+0x30]<<10`. A match adds the signed byte delta from +0x254, +0x255 or +0x256 and increments the word at +0x1d8 while clearing +0x1dc. With no upper match, the original compares strictly less than the three lower thresholds from +0x248, +0x249 and +0x24a. A match adds signed delta +0x250, +0x251 or +0x252, clears +0x1d8 and increments +0x1dc. With no match, it clears both counters and uses the current quantizer. Word increments wrap modulo 2³². The original bounds the adjusted number using the signed halfwords at +0x244 (upper) and +0x246 (lower), then stores the low byte at +0x1d4.

The 600 bounded native cases exercise all six delta branches, neutrality, threshold equality, numerator division with remainder, signed deltas, cap precedence, limits and wrap. The verifier checks native divide operands, final state bytes and exact stop `0x63a835ac`, before reporter preparation. These fixtures use private numerical state with positive factors, ordered quantizer bounds and ordinary nonnegative size values. Wrap fixtures distinguish the arithmetic width. The factors and cap stay within the range where the low 32 bits of each product or shift preserve the stated value. The replay seeds r6 and r7 with the same current quantizer. The domain supports LOCATED for the indexed parent based on this interior slice. Earlier selection, later reporting and image behavior remain open.

Run with Python and Unicorn 2.1.4. Membership uses Capstone 5.0.7 and the corrected SQLite index with xrefs.

```sh
python verify.py "$ORIL_IMAGE" > receipt.json
python verify.py "$ORIL_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl docs/avcam-map/shards/S2D_codecs_raw_aif.json
```

Both receipts have SHA-256 `eb1197dc7393900a67594eaeb17952f57f69736e5ea35ed03fa5d5111d330813`. The membership pass checked 64 tracked and pending inputs. The prior tag notes reference the same entry as provenance and do not give it function credit. The S2D ledger had two located functions before E0787 entered the repository. The E0787 change promoted four tags and left that aggregate unchanged. The target-size producer at `0x63a83080` belongs to S9R under deterministic ownership, and `0x63a82740` shares the option-report windows covered in the separate SFRA packet.

### verify.py

```python
"""Replay original still-image quantizer adjustment on staged numeric state."""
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
    vm.hook_add(u.UC_HOOK_MEM_READ,memory)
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
from struct import pack_into

ENTRY, STOP, DIV = 0x63a834d2, 0x63a835ac, 0x635d9da0
FACTORS = (64,80,96,160,144,128)
DELTAS = (-11,-7,-3,9,5,1)


def main():
    trials = []
    sizes = (2048,4095,4096,5119,5120,6143,6144,8192,8193,9216,9217,10240,10241)
    scales = ((2048,6,3),(2051,5,3))
    for base_size, scale, divisor in scales:
        target = 2*base_size*scale//divisor
        edges = [target*n//128 for n in FACTORS]
        all_sizes = sorted(set(sizes).union(t+d for t in edges for d in (-1,0,1)))
        for size, cap, q, counters in product(all_sizes,(9,16),(4,24,59),((3,7),(0xffffffff,0xffffffff))):
            lo = [target*n//128 for n in FACTORS[:3]]
            hi = [target*n//128 for n in FACTORS[3:]]
            hi[0] = min(hi[0],cap*1024)
            direction, index = "same", None
            for i,t in enumerate(hi):
                if size>t:
                    direction,index = "high",i+3
                    break
            if direction=="same":
                for i,t in enumerate(lo):
                    if size<t:
                        direction,index = "low",i
                        break
            delta = DELTAS[index] if index is not None else 0
            want_q = min(60,max(2,q+delta))
            up,down = counters
            state = bytearray(b"\xa5"*0x260)
            pack_into("<B",state,0x2b,divisor)
            pack_into("<I",state,0x30,cap)
            pack_into("<B",state,0x1d4,q)
            pack_into("<2I",state,0x1d8,up,down)
            pack_into("<2h",state,0x244,60,2)
            for off,n in zip((0x248,0x249,0x24a,0x24c,0x24d,0x24e),FACTORS):
                pack_into("<B",state,off,n)
            for off,n in zip((0x250,0x251,0x252,0x254,0x255,0x256),DELTAS):
                pack_into("<b",state,off,n)
            expected = state.copy()
            pack_into("<B",expected,0x1d4,want_q)
            pack_into("<2I",expected,0x1d8,((up+1)&0xffffffff) if direction=="high" else 0,
                      ((down+1)&0xffffffff) if direction=="low" else 0)
            _,writes,calls,_,(actual,),_=replay(ENTRY,{0:base_size,4:DEST,5:size,6:q,7:q,8:scale},
                ((ENTRY,STOP),(DIV,0x635da034)),scratch=((DEST,DEST+len(state)),),
                staged=((DEST,state),),stop=STOP,calls=(DIV,),limit=700,stack_bytes=40)
            assert len(calls)==1 and calls[0][1][:2]==(2*base_size*scale,divisor)
            assert actual==expected,(size,cap,q,counters,direction,actual[0x1d4:0x1e0].hex(),expected[0x1d4:0x1e0].hex())
            trials.append([size,cap,q,*counters,direction,index,want_q,base_size,scale,divisor,target])
    assert {item[6] for item in trials}=={None,0,1,2,3,4,5}
    print(json.dumps({"image_sha256":SHA,"start":hex(ENTRY),"stop":hex(STOP),"cases":trials}))


if __name__=="__main__":
    main()
```

### membership.py

```python
"""Verify the original S2D quantizer entry and named attribution."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE, ENTRY, CALL = 0x635c6000, 0x63a834a8, 0x63a8361a
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
image = Path(sys.argv[1]).read_bytes()
assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
s = avcam_shards._signals(db)
owners = avcam_shards._propagate(avcam_shards._own_domains(s),s)
assert s["meta"]["image_sha256"] == SHA and len(s["functions"]) == 58144
assert owners[ENTRY] == "2D"
assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(ENTRY,)).fetchall()==[(308,"code","prologue")]
assert db.execute("SELECT caller_va,callee_va,kind FROM call_edge WHERE site_va=?",(CALL,)).fetchall()==[(0x63a835dc,ENTRY,"bl")]
insn, = Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(image[CALL-BASE:CALL-BASE+4],CALL)
assert (insn.mnemonic,insn.op_str)==("bl",f"#{ENTRY:#x}")
text, = db.execute("SELECT text FROM string_ref JOIN string ON va=string_va WHERE function_va=? AND site_va=?",(ENTRY,0x63a835bc)).fetchone()
assert text == "[SFRA][RATECONTROL]  size=%d, tsize=%d, minf=%2d, maxf=%2d, qscl=%d.%d "
for path in sys.argv[3:]:
    raw = Path(path).read_text().lower()
    if Path(path).name == "S2D_codecs_raw_aif.json":
        # Existing tag notes cite this entry. Check only the function aggregate.
        raw = json.dumps(json.loads(raw)["functions"])
    assert f"{ENTRY:08x}" not in raw and str(ENTRY) not in raw,path
print(json.dumps({"denominator":58144,"row":[hex(ENTRY),308,"2D"],"call":hex(CALL),
                  "checked_ledgers":len(sys.argv[3:])},indent=2))
```
