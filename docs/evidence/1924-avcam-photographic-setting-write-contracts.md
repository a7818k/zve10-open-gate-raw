# E1924 — Six photographic settings write contracts

E0774 established local behavior for the camera settings, and E0779 gave the six function entries DECOMPILED credit. This record qualifies their complete local write contracts on the ILCE-6400 v2.00 ORIL image at base `0x635c6000`, 16,674,456 bytes, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Each entry returns one in r0. Its full body from entry through `bx lr` matches the SHA-256 in the E0779 ledger.

The input record is initially in r0 and is disjoint from the prepared writable state. Offsets in the table refer to the state base `0x64407c40` resolved from each routine's own original literal and PC-relative addition. Multibyte input fields are little-endian. Each two-byte field is read as two byte loads, high byte first, then low byte. The two values are combined before the store. Byte-to-word assignments zero-extend.

| Setting and exact entry | Input bytes and ordered state writes | Isolated native returns |
| --- | --- | ---: |
| AF range limits `0x63bdacd4` | Copy bytes +8 and +9 to +0x580 and +0x581, then increment the existing byte at +0x582 modulo 256. | 518 |
| Iris dial `0x63bdad34` | Write the halfword from +8 to +0x2a8, then the bytes from +10 and +11 as words at +0x2ac and +0x2b0. | 1,030 |
| Color depth `0x63bdad58` | Copy six bytes from +8 through +13 into +0x650 through +0x655 in order. These stores preserve the input bit patterns. | 1,542 |
| RGB matrix `0x63bdad88` | Write nine halfwords from +8 through +25 into +0x656 through +0x667, followed by one byte from +26 into +0x668. | 4,870 |
| Still stabilization `0x63bdae44` | Byte +8 populates the words at +0x778, +0x76c. Byte +9 populates +0x77c, +0x770. The halfword from +10 populates +0x780, +0x774. | 1,030 |
| Movie stabilization `0x63bdae74` | Byte +8 populates the words at +0x784, +0x76c. Byte +9 populates +0x788, +0x770. The halfword from +10 populates +0x78c, +0x774. | 1,030 |

For both stabilization modes, the dedicated store precedes its shared counterpart. Four additional native calls exercise both two-call orders on state carried over from the first call. The second call replaces the shared triple and retains the other mode's dedicated triple.

The 10,024 native returns include per-byte sweeps through 0–255, joined patterns, and the four paired calls. The AF counter also traverses every starting byte. Disassembly confirms the complete, branch-free bodies, including their original return instructions. Each replay checks the ordered data reads, store addresses, widths and values, the full prepared state after return, the unchanged input, and the return PC, r0, SP, LR and r4–r11. Mapped code and inputs are read-only; the execution uses private host fixtures. The coverage applies to these local settings writers. Later color rendering, autofocus behavior and stabilization movement remain outside the evidence.

These are six existing S9R function rows moving from DECOMPILED to SPEC_READY. E0779 remains the historical baseline for those rows. E0774's separate command grades receive no increment.

## Reproduction

Save the two Python blocks below in one directory. Run the membership check from the repository root with the corrected stock index and the checked-in E0779 ledger. Use Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python path/to/verify.py "$ORIL_IMAGE" > receipt.json
PYTHONPATH=. python path/to/membership.py "$ORIL_IMAGE" "$AVCAM_INDEX" docs/avcam-map/setting-functions.jsonl
```

Both independently extracted copies of the image reproduced receipt SHA-256 `db3c6824ca6b737ce857ecae8f2d28f7659fbed3637dc9571889a6bc399db50c`.

### verify.py

```python
"""Verify six stock photographic field writers on private input and state fixtures."""
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from struct import unpack_from
import json
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC
from unicorn import UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_READ
from unicorn import arm_const as arm

BASE = 0x635C6000
IMAGE_SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
CONTEXT = 0x64407C40
STATE_START, STATE_END = 0x280, 0x7A0
SOURCE, RETURN, STACK = 0x12000000, 0x12100000, 0x12200800
CODE_PAGE = 0x63BDA000


@dataclass(frozen=True)
class Field:
    source: int
    size: int
    store_size: int
    targets: tuple


@dataclass(frozen=True)
class Routine:
    name: str
    entry: int
    end: int
    fields: tuple


ROUTINES = (
    Routine("AF range limits", 0x63BDACD4, 0x63BDACF2,
            (Field(8,1,1,(0x580,)), Field(9,1,1,(0x581,)))),
    Routine("iris dial", 0x63BDAD34, 0x63BDAD54,
            (Field(8,2,2,(0x2A8,)), Field(10,1,4,(0x2AC,)), Field(11,1,4,(0x2B0,)))),
    Routine("color depth", 0x63BDAD58, 0x63BDAD84,
            tuple(Field(8+i,1,1,(0x650+i,)) for i in range(6))),
    Routine("RGB matrix", 0x63BDAD88, 0x63BDAE02,
            tuple(Field(8+2*i,2,2,(0x656+2*i,)) for i in range(9)) + (Field(26,1,1,(0x668,)),)),
    Routine("still stabilization", 0x63BDAE44, 0x63BDAE70,
            (Field(8,1,4,(0x778,0x76C)), Field(9,1,4,(0x77C,0x770)), Field(10,2,2,(0x780,0x774)))),
    Routine("movie stabilization", 0x63BDAE74, 0x63BDAEA0,
            (Field(8,1,4,(0x784,0x76C)), Field(9,1,4,(0x788,0x770)), Field(10,2,2,(0x78C,0x774)))),
)


def instructions(image, routine):
    view = image[routine.entry-BASE:routine.end-BASE]
    decoded = list(Cs(CS_ARCH_ARM,CS_MODE_THUMB).disasm(view,routine.entry))
    assert decoded[-1].address+decoded[-1].size == routine.end
    assert (decoded[-1].mnemonic,decoded[-1].op_str) == ("bx","lr")
    allowed = {"ldr","ldrb","ldrb.w","add","adds","orr.w","movs","str.w","strb.w","strh.w"}
    assert all(ins.mnemonic in allowed for ins in decoded[:-1])
    load = decoded[0]
    assert load.mnemonic == "ldr" and load.op_str.startswith("r3, [pc, #")
    displacement = int(load.op_str.split("#")[1].rstrip("]"),0)
    literal = ((load.address+4)&~3) + displacement
    add, = [i for i in decoded if (i.mnemonic,i.op_str)==("add","r3, pc")]
    delta, = unpack_from("<I",image,literal-BASE)
    assert (delta+add.address+4)&0xffffffff == CONTEXT
    return literal


def expected(routine, record, state, source):
    observations = []
    for field in routine.fields:
        at, n = field.source, field.size
        for offset in reversed(range(at,at+n)):
            observations.append(("read",source+offset,1))
        value = int.from_bytes(record[at:at+n],"little")
        word = value.to_bytes(field.store_size,"little")
        for dest in field.targets:
            pos = dest-STATE_START
            state[pos:pos+len(word)] = word
            observations.append(("write",CONTEXT+dest,len(word),value))
    if routine == ROUTINES[0]:
        pos = 0x582-STATE_START
        state[pos] = (state[pos]+1) & 255
        observations.extend((("read",CONTEXT+0x582,1),("write",CONTEXT+0x582,1,state[pos])))
    return observations


def fixtures(routine):
    width = max(f.source+f.size for f in routine.fields)
    pattern = bytearray((17+43*i)&255 for i in range(40))
    for offset in range(8,width):
        for value in range(256):
            sample = pattern.copy()
            sample[offset] = value
            yield bytes(sample), (value+3*offset)&255, offset&1
    for value in (0,1,127,128,254,255):
        yield bytes([value])*40, value, value&1


def main(image):
    assert __debug__ and len(image)==16_674_456 and sha256(image).hexdigest()==IMAGE_SHA
    literal = {r.entry:instructions(image,r) for r in ROUTINES}
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(CODE_PAGE,4096,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(CODE_PAGE,image[CODE_PAGE-BASE:CODE_PAGE-BASE+4096])
    vm.mem_map(CONTEXT & ~4095,8192)
    vm.mem_map(SOURCE,4096,UC_PROT_READ)
    vm.mem_map(RETURN,4096,UC_PROT_READ|UC_PROT_EXEC)
    observed = []
    def memory(_vm,kind,address,size,value,_data):
        if kind==UC_MEM_READ:
            observed.append(("read",address,size))
        else:
            observed.append(("write",address,size,value&((1<<(8*size))-1)))
    vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)
    saved = tuple(getattr(arm,f"UC_ARM_REG_R{i}") for i in range(4,12))
    for i,register in enumerate(saved):
        vm.reg_write(register,0x34510000+i)
    vm.reg_write(arm.UC_ARM_REG_SP,STACK)
    vm.reg_write(arm.UC_ARM_REG_LR,RETURN|1)
    initial = vm.context_save()
    baseline = bytes((i*11+85)&255 for i in range(STATE_END-STATE_START))

    def execute(routine,record,state,misaligned):
        source = SOURCE+64+misaligned
        vm.context_restore(initial)
        vm.mem_write(source,record)
        vm.reg_write(arm.UC_ARM_REG_R0,source)
        observed.clear()
        vm.emu_start(routine.entry|1,RETURN,count=64)
        predicted = [("read",literal[routine.entry],4),*expected(routine,record,state,source)]
        assert observed == predicted, (routine.name, observed, predicted)
        assert vm.reg_read(arm.UC_ARM_REG_PC)==RETURN and vm.reg_read(arm.UC_ARM_REG_R0)==1
        assert vm.reg_read(arm.UC_ARM_REG_SP)==STACK and vm.reg_read(arm.UC_ARM_REG_LR)==RETURN|1
        assert all(vm.reg_read(reg)==0x34510000+i for i,reg in enumerate(saved))
        assert bytes(vm.mem_read(CONTEXT+STATE_START,len(state))) == state
        assert bytes(vm.mem_read(source,len(record))) == record

    results = []
    for routine in ROUTINES:
        digest = sha256()
        count = 0
        for record,counter,misaligned in fixtures(routine):
            state = bytearray(baseline)
            state[0x582-STATE_START]=counter
            vm.mem_write(CONTEXT+STATE_START,bytes(state))
            execute(routine,record,state,misaligned)
            digest.update(record+bytes([counter,misaligned])+state)
            count += 1
        results.append([routine.name,hex(routine.entry),count,digest.hexdigest()])

    # Preserve the actual state across both calls; both orderings must work.
    paired = []
    for a,b in ((ROUTINES[4],ROUTINES[5]),(ROUTINES[5],ROUTINES[4])):
        state=bytearray(baseline)
        vm.mem_write(CONTEXT+STATE_START,bytes(state))
        for j,routine in enumerate((a,b)):
            record=bytes((i*17+91*j)&255 for i in range(40))
            execute(routine,record,state,j)
        paired.append([a.name,b.name,sha256(state).hexdigest()])
    print(json.dumps({"image_sha256":IMAGE_SHA,"routines":results,"paired_stabilization":paired}, indent=2))


if __name__ == "__main__":
    main(Path(sys.argv[1]).read_bytes())
```

### membership.py

```python
"""Confirm the six exact S9R rows and their original E0779 body fingerprints."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, IMAGE_SHA, ROUTINES

SETTING_IDS = (0x40da,0x40e0,0x40f2,0x40f3,0x4100,0x4101)


def verify(image, index, ledger):
    assert __debug__ and sha256(image).hexdigest()==IMAGE_SHA
    previous = {int(row["va"],16):row for row in map(json.loads,ledger.read_text().splitlines())}
    assert len(previous)==392
    decoder = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    with avcam_shards._connect(index) as db:
        signals=avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"]==IMAGE_SHA and len(signals["functions"])==58144
        owners=avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for routine,setting_id in zip(ROUTINES,SETTING_IDS):
            row = previous[routine.entry]
            assert row["state"]=="DECOMPILED" and row["shard"]==owners.get(routine.entry,"9R")=="9R"
            assert row["roles"]["handler"]==[[setting_id,"E0774"]]
            assert db.execute("SELECT size,region FROM function WHERE va=?",(routine.entry,)).fetchall()==[
                (row["index_size"],"code")]
            original=image[routine.entry-BASE:routine.end-BASE]
            assert sha256(original).hexdigest()==row["body_sha256"]
            assert row["library_log_edges"]==[] and row["return_sites"]==[hex(routine.end-2)]
            assert len(list(decoder.disasm(original,routine.entry)))==row["body_instruction_count"]


if __name__=="__main__":
    ledger=Path(sys.argv[3]) if len(sys.argv)>3 else Path("docs/avcam-map/setting-functions.jsonl")
    verify(Path(sys.argv[1]).read_bytes(),Path(sys.argv[2]),ledger)
    print("Six E0779 entries, prior grades, body hashes, roles and index memberships verified.")
```
