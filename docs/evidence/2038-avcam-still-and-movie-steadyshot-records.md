# E2038 — Still and movie SteadyShot settings

The ILCE-6400 v2.00 stock ORIL is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. E0773 locates twelve comparisons in the two original checkers. E0774 identifies both setting commands. This replay follows values from two consecutive original writers through the first formatted diagnostic. It distinguishes the most recently written settings from the settings retained for each capture mode.

| Saved triple | Information word | Body-axis word | Focal-length halfword |
| --- | --- | --- | --- |
| Shared | `0x644083ac` | `0x644083b0` | `0x644083b4` |
| Still | `0x644083b8` | `0x644083bc` | `0x644083c0` |
| Movie | `0x644083c4` | `0x644083c8` | `0x644083cc` |

The still writer `0x63bdae44` and the movie writer `0x63bdae74` read request bytes +8 and +9 and the little-endian halfword at +10. They zero-extend each byte into a separate word. Both writers store each field in their own mode record and then the shared record before moving to the next field. Each returns 1. Running the writers in opposite orders permits all six comparisons to be tested without staging a reported mode mismatch. The verifier checks every original write and reads back the full private state page after each writer.

With marker word 1, checker `0x63bda694` (still) or `0x63bda76c` (movie) compares the shared information, axis and focal length, then its own three fields in the same order. The first difference selects the stock label. For the shared fields both checkers use identical format addresses with different checker names. The final mode-specific focal-length mismatch tail-branches to the logger at `0x6393ff0c`, which calls the formatter. For a different marker, neither checker reads any of the three records. On a quiet return each restores SP and returns `0x64407c40` in r0.

| Field | Shared format | Still format | Movie format |
| --- | --- | --- | --- |
| `steadyshot_info` | `0x63f8264c` | `0x63f82710` | `0x63f827e6` |
| `steadyshot_body_axis` | `0x63f82688` | `0x63f82752` | `0x63f82828` |
| `us_steadyshot_focal_length` | `0x63f826c9` | `0x63f82799` | `0x63f8286f` |

Still and movie tag names add the stock suffixes `_still` or `_movie`. The checker names are `CheckSetSteadyShotAdvancedStill` and `CheckSetSteadyShotAdvancedMovie`. The native logger formats the saved and requested values as decimal ASCII. The verifier checks the exact 129-byte buffer, text length, and the first consumer arguments at `0x6393f794`. It stops before that consumer runs. Seven independently staged wide-word fixtures per checker, bank and word lane distinguish a 32-bit saved comparison from byte comparison and establish signed decimal spelling for the wider saved values. The stock writers here only generate values up to 255 in these words.

Per extraction, 9,200 checker trials produced 8,430 verified first-consumer stops and 770 quiet returns. Each trial includes both complete native writers, for 18,400 writer returns. The 56 wide-word controls stage their selected word after these writers return. The corpus covers complementary and adjacent settings for all byte values, 519 distinct saved halfwords across both byte lanes with complementary and successor requests, all 64 mismatch masks and six alternate markers. All twelve original format references and the distinct checker names are verified from original instructions. Eight format references are present in the generic index. The shared formats count once each, giving nine canonical local tag promotions. Physical stabilization, focal-length units and delivery beyond the first consumer remain open.

## Reproduction

Place the two scripts in PACKET. Run from the repository root with Unicorn 2.1.4, Capstone 5.0.7, the corrected first-party SQLite index, and the two independent extractions of the stock updater. Membership defaults to merged revision `14eada64`. The same nine grades were checked on pending research head `a2c3c52c`.

```sh
python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Both receipts have SHA-256 `adb60d02512f1c3f48c7f179a6541223d000b8f9eccb7c622eafe9de38a5276d`.

### verify.py

```python
"""Replay the two stock Advanced SteadyShot writers, checkers and first diagnostics."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
from struct import pack
import json
import sys

import unicorn as u
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
WRITERS = (0x63bdae44, 0x63bdae74)
CHECKERS = (0x63bda694, 0x63bda76c)
LABELS = (0x63f85866, 0x63f85cb8)
NAMES = ("CheckSetSteadyShotAdvancedStill", "CheckSetSteadyShotAdvancedMovie")
TAGS = ("steadyshot_info", "steadyshot_body_axis", "us_steadyshot_focal_length")
RECORDS = (0x644083ac, 0x644083b8, 0x644083c4)
FORMATS = ((0x63f8264c, 0x63f82688, 0x63f826c9),
           (0x63f82710, 0x63f82752, 0x63f82799),
           (0x63f827e6, 0x63f82828, 0x63f8286f))
WIDTHS = (4, 4, 2)
HUB, LOCALE, INIT = 0x64407c40, 0x643aa2c0, 0x6455e6d4
LOGGER, FORMATTED, CONSUMER = 0x6393ff0c, 0x6393ff30, 0x6393f794
STACK, INPUT, END = 0x15000000, 0x15002000, 0x15003000
SP = STACK + 0x1f00
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(12)]
CODE = (0x63bda000, 0x63be0000, 0x6393f000, 0x63ab7000, 0x63ab8000, 0x63ab9000,
        0x63abb000, 0x63abc000, 0x63abd000, 0x63abe000, 0x63abf000, 0x63ac2000,
        0x63ac4000, 0x635d9000)
DATA = (0x63f82000, 0x63f85000, 0x63e39000, 0x63e3a000, 0x63ed8000)
PAGE = RECORDS[0] & ~4095


def tag(bank, lane):
    return TAGS[lane] + ("", "_still", "_movie")[bank]


class Replay:
    def __init__(self, image):
        assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
        self.image = image
        self.vm = vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for p in CODE + DATA + (PAGE, LOCALE & ~4095, INIT & ~4095):
            extra = u.UC_PROT_EXEC if p in CODE else 0 if p in DATA else u.UC_PROT_WRITE
            vm.mem_map(p, 4096, u.UC_PROT_READ | extra)
            vm.mem_write(p, self.original(p, 4096))
        vm.mem_map(STACK, 8192, u.UC_PROT_READ | u.UC_PROT_WRITE)
        vm.mem_map(INPUT, 4096, u.UC_PROT_READ)
        vm.mem_map(END, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
        vm.hook_add(u.UC_HOOK_MEM_WRITE, self.write)
        vm.hook_add(u.UC_HOOK_MEM_READ, self.read, begin=PAGE, end=PAGE+4095)
        for address in (LOGGER, FORMATTED, CONSUMER):
            vm.hook_add(u.UC_HOOK_CODE, self.observe, begin=address, end=address)
        for bank, formats in enumerate(FORMATS):
            for lane, address in enumerate(formats):
                raw = f"FW: LiroSeq ParamCheckErr@%s[{tag(bank,lane)}] cur:%d req:%d".encode() + b"\0"
                assert self.original(address, len(raw)) == raw
        for ptr, name in zip(LABELS, NAMES):
            assert self.original(ptr, len(name)+1) == name.encode() + b"\0"

    def original(self, a, n):
        return self.image[a-BASE:a-BASE+n]

    def write(self, vm, kind, addr, size, value, _):
        if PAGE <= addr < addr+size <= PAGE+4096:
            self.stores.append((addr, size, value))
        else:
            assert any(lo <= addr < addr+size <= hi for lo,hi in (
                (STACK, SP), (LOCALE, LOCALE+54), (INIT, INIT+8)))

    def read(self, vm, kind, addr, size, value, _):
        self.reads.append((addr, size))

    def observe(self, vm, pc, size, _):
        if pc == LOGGER:
            self.calls.append(tuple(vm.reg_read(r) for r in R[:4]))
        elif pc == FORMATTED:
            self.buffer = vm.reg_read(arm.UC_ARM_REG_SP)
            self.length = vm.reg_read(R[0])
            self.text = bytes(vm.mem_read(self.buffer,129))
        else:
            assert vm.reg_read(arm.UC_ARM_REG_SP) == self.buffer
            assert tuple(vm.reg_read(r) for r in R[:3]) == (1,self.buffer,min(self.length,128))
            assert vm.mem_read(self.buffer,129) == self.text
            vm.emu_stop()

    def prepare(self, fields, marker=1):
        vm = self.vm
        vm.mem_write(INPUT, b"\xb7"*8 + pack("<BBH", *fields))
        vm.mem_write(STACK, b"\xa5"*8192)
        for i, reg in enumerate(R):
            vm.reg_write(reg, 0x37370000+i)
        vm.reg_write(R[0], INPUT)
        vm.reg_write(R[1], marker)
        vm.reg_write(arm.UC_ARM_REG_SP, SP)
        vm.reg_write(arm.UC_ARM_REG_LR, END|1)
        self.reads, self.stores, self.calls = [], [], []
        self.buffer = self.length = self.text = None

    def store(self, mode, values):
        self.prepare(values)
        vm = self.vm
        before = bytearray(vm.mem_read(PAGE,4096))
        expected = []
        for i,(width,v) in enumerate(zip(WIDTHS,values)):
            for bank in (mode+1,0):
                address = RECORDS[bank]+4*i
                expected.append((address,width,v))
                before[address-PAGE:address-PAGE+width] = v.to_bytes(width,"little")
        vm.emu_start(WRITERS[mode]|1, END, count=32)
        assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(R[0]) == 1
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP and not self.reads and not self.calls
        assert self.stores == expected and vm.mem_read(PAGE,4096) == before

    def trial(self, mode, shared, specific, request, marker=1, wide=None):
        vm = self.vm
        vm.mem_write(PAGE, b"\xa7"*4096)
        self.store(mode, specific)
        self.store(1-mode, shared)
        banks = [list(shared),list(specific)]
        registers = (0, mode+1)
        if wide is not None:
            which,lane,v = wide
            assert lane in (0,1)
            banks[which][lane] = v
            vm.mem_write(RECORDS[registers[which]]+4*lane, pack("<I",v))
        saved = bytes(vm.mem_read(PAGE,4096))
        self.prepare(request, marker)
        for addr,n in ((LOCALE,54),(INIT,8)):
            vm.mem_write(addr,self.original(addr,n))
        vm.emu_start(CHECKERS[mode]|1, END, count=48000)
        expected_reads = []
        first = None
        if marker == 1:
            for which,bank in enumerate(registers):
                for i,requested in enumerate(request):
                    expected_reads.append((RECORDS[bank]+4*i,WIDTHS[i]))
                    old = banks[which][i]
                    if old != requested:
                        first = bank,i,old,requested
                        break
                if first:
                    break
        assert self.reads == expected_reads and not self.stores and vm.mem_read(PAGE,4096) == saved
        assert all(vm.mem_read(a,32) == b"\xa5"*32 for a in (STACK,SP))
        if first is None:
            assert vm.reg_read(arm.UC_ARM_REG_PC) == END and vm.reg_read(arm.UC_ARM_REG_SP) == SP
            assert vm.reg_read(R[0]) == HUB and not self.calls and self.text is None
            return "", ""
        bank,i,old,requested = first
        assert self.calls == [(FORMATS[bank][i],LABELS[mode],old,requested)]
        label = tag(bank,i)
        decimal = old-(1<<32) if old & (1<<31) else old
        text = f"FW: LiroSeq ParamCheckErr@{NAMES[mode]}[{label}] cur:{decimal} req:{requested}"
        assert vm.reg_read(arm.UC_ARM_REG_PC) == CONSUMER and self.length == len(text)
        assert self.text == text.encode().ljust(129,b"\0")
        return label, text


def verify(image):
    vm = Replay(image)
    reports = []
    halves = sorted(set(range(256)) | {i<<8 for i in range(256)} |
                    {257,999,1000,9999,10000,32767,32768,65534,65535})
    for mode in range(2):
        for which in (0,1):
            for lane,limit in enumerate((255,255,65535)):
                for old in (halves if lane==2 else range(256)):
                    new = [0x21,0x34,0x5678]
                    for value in (old^limit, (old+1)&limit):
                        new[lane] = value
                        banks = [new.copy(),new.copy()]
                        banks[which][lane] = old
                        reports.append(vm.trial(mode,*banks,new))
                if lane<2:
                    for wide in (0x100,0x1ff,0x10000,0x7fffffff,0x80000000,0xffffff00,0xffffffff):
                        new = [0x21,0x34,0x5678]
                        new[lane] = wide & 255
                        reports.append(vm.trial(mode,new,new,new,wide=(which,lane,wide)))
        for mask in range(64):
            target = (0x88,0x77,0x100)
            banks = [[v^(1 if mask&(1<<(3*b+i)) else 0) for i,v in enumerate(target)] for b in range(2)]
            for marker in (1,0,2,255,0x101,0x10001,0xffffffff):
                reports.append(vm.trial(mode,*banks,target,marker))
    return {"image_sha256":SHA,"calls":len(reports),"halfword_samples":len(halves),
            "results":dict(sorted(Counter(label or "quiet" for label,_ in reports).items())),
            "result_sha256":sha256(json.dumps(reports).encode()).hexdigest()}


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]).read_bytes()),indent=2))
```

### membership.py

```python
"""Verify the two original SteadyShot paths and nine canonical diagnostic tags."""
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, CHECKERS, CONSUMER, FORMATS, FORMATTED, HUB, LABELS
from verify import LOGGER, NAMES, RECORDS, SHA, WIDTHS, WRITERS, tag

DEFAULT = "14eada64"
GETTER = 0x63be0c7c
COMMANDS = (0x4100, 0x4101)
COMPARE_DELTAS = (0x16, 0x2c, 0x48, 0x5e, 0x74, 0x90)
STORE_DELTAS = ((6, 10), (16, 20), (34, 38))


def verify(image, index, refs):
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    cs = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(va):
        i = next(cs.disasm(image[va-BASE:va-BASE+4], va))
        return i.mnemonic, i.op_str

    def pic(load, add, reg):
        mnemonic, operands = op(load)
        assert mnemonic == "ldr" and operands.startswith(f"{reg}, [pc, #")
        assert op(add) == ("add", f"{reg}, pc")
        offset = int(operands.split("#")[1][:-1], 0)
        literal = ((load+4)&~3)+offset
        return (unpack_from("<I", image, literal-BASE)[0]+add+4)&0xffffffff

    def stock_text(va, expected):
        raw = expected.encode()+b"\0"
        assert image[va-BASE:va-BASE+len(raw)] == raw

    assert pic(GETTER, GETTER+2, "r0") == HUB
    assert op(GETTER+4) == ("bx", "lr")
    assert op(FORMATTED-4) == ("bl", "#0x63abea24")
    assert op(FORMATTED) == ("cmp", "r0, #0")
    assert op(0x6393ff46) == ("bl", f"#{CONSUMER:#x}")
    assert op(0x6393ff44) == ("mov", "r1, sp")
    assert op(0x6393ff40) == ("movs", "r0, #1")

    sites, tags, xrefs = {}, {}, {}
    expected_xrefs = {}
    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1", uri=True) as db:
        assert db.execute("SELECT value FROM meta WHERE key='image_sha256'").fetchone() == (SHA,)
        assert db.execute("SELECT count(*) FROM function").fetchone() == (58144,)
        for mode, (writer, checker, label, name) in enumerate(zip(WRITERS,CHECKERS,LABELS,NAMES)):
            assert db.execute("SELECT handler,checker FROM command WHERE command_id=?",
                              (COMMANDS[mode],)).fetchone() == (writer|1,checker|1)
            stock_text(label, name)
            assert pic(writer,writer+4,"r3") == HUB
            assert op(writer+2) == ("ldrb", "r2, [r0, #8]")
            assert op(writer+14) == ("ldrb", "r2, [r0, #9]")
            assert op(writer+24) == ("ldrb", "r1, [r0, #0xb]")
            assert op(writer+26) == ("ldrb", "r2, [r0, #0xa]")
            assert op(writer+30) == ("orr.w", "r2, r2, r1, lsl #8")
            assert op(writer+28) == ("movs", "r0, #1")
            assert op(writer+42) == ("bx", "lr")
            for field,(mode_store,shared_store) in enumerate(STORE_DELTAS):
                opcode = "str.w" if WIDTHS[field]==4 else "strh.w"
                for bank,delta in ((mode+1,mode_store),(0,shared_store)):
                    offset = RECORDS[bank]+4*field-HUB
                    assert op(writer+delta) == (opcode, f"r2, [r3, #{offset:#x}]")

            assert op(checker+6) == ("bl", f"#{GETTER:#x}")
            assert op(checker+10) == ("cmp", "r6, #1")
            quiet = checker+0xa4
            assert op(checker+14) == ("bne", f"#{quiet:#x}")
            assert op(quiet) == ("pop", "{r4, r5, r6, pc}")
            for i,delta in enumerate(COMPARE_DELTAS):
                cmp = checker+delta
                field = i%3
                bank = 0 if i<3 else mode+1
                offset = RECORDS[bank]+4*field-HUB
                saved_reg = "r0" if i==0 else "r5"
                if WIDTHS[field]==4:
                    assert op(cmp-6) == ("ldr.w", f"r2, [{saved_reg}, #{offset:#x}]")
                    assert op(cmp-2) == ("ldrb", f"r3, [r4, #{8+field}]")
                else:
                    assert op(cmp-12) == ("ldrb", "r1, [r4, #0xb]")
                    assert op(cmp-10) == ("ldrb", "r3, [r4, #0xa]")
                    assert op(cmp-8) == ("ldrh.w", f"r2, [{saved_reg}, #{offset:#x}]")
                    assert op(cmp-4) == ("orr.w", "r3, r3, r1, lsl #8")
                assert op(cmp) == ("cmp", "r2, r3")
                assert op(cmp+2) == ("beq", f"#{(quiet if i==5 else cmp+16):#x}")
                fmt = FORMATS[bank][field]
                name_tag = tag(bank,field)
                assert pic(cmp+4,cmp+8,"r0") == fmt
                assert pic(cmp+6,cmp+10,"r1") == label
                assert op(cmp+(16 if i==5 else 12)) == ("b.w" if i==5 else "bl", f"#{LOGGER:#x}")
                expected = f"FW: LiroSeq ParamCheckErr@%s[{name_tag}] cur:%d req:%d"
                stock_text(fmt, expected)
                assert db.execute("SELECT text FROM string WHERE va=?", (fmt,)).fetchone() == (expected,)
                assert db.execute("SELECT string_va FROM string_tag WHERE tag=?", (name_tag,)).fetchall() == [(fmt,)]
                tags[name_tag] = hex(fmt)
                sites[hex(cmp)] = {"tag":name_tag,"name":name,"format":hex(fmt)}
                if field!=0:
                    expected_xrefs.setdefault(fmt,set()).add((checker,cmp+8))
                xrefs[fmt] = set(db.execute(
                    "SELECT function_va,site_va FROM string_ref WHERE string_va=?", (fmt,)))
    assert all(value==expected_xrefs.get(fmt,set()) for fmt,value in xrefs.items())
    assert len(sites)==12 and len(tags)==len(set(tags.values()))==9
    for ref in refs:
        source = subprocess.check_output(["git", "show", f"{ref}:docs/avcam-map/shards/S9R_residue.json"])
        rows = [r for r in json.loads(source)["items"]["tags"] if r["tag"] in tags]
        assert len(rows)==9
        assert {r["tag"]:(r["strings"],r["state"]) for r in rows} == {
            t:(1,"DECOMPILED") for t in tags}
    return {"image_sha256":SHA,"shard":"9R","index_functions":58144,
            "formats":tags,"comparisons":sites,"generic_format_xrefs":sum(map(len,xrefs.values())),"refs":list(refs)}


if __name__ == "__main__":
    image,index = map(Path,sys.argv[1:3])
    print(json.dumps(verify(image.read_bytes(),index,sys.argv[3:] or [DEFAULT]),indent=2,sort_keys=True))
```
