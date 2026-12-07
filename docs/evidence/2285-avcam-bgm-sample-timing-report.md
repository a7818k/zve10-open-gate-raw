# E2285 — Background-music output sample timing

The original audio-output routine contains the only canonical S9R format tagged `h`. It takes an audio presentation timestamp, transfer counts and sample positions. The previous LOCATED note identified the format and call. Original Thumb execution now verifies the widths, order and sources of all eight operands, the relative-position subtraction, and the separate counter update after the call.

| Format field | Native source at the prepared report | Width |
| --- | --- | --- |
| `a_pts` | Two words at SP+0x48, previously written from the staged timing result | 64 bits |
| `v_trans` | Word at context +0x288 | 32 bits |
| `a_trans` | Prepared r6 | 32 bits |
| `a_sample` | Pair at context +0x58 | 64 bits |
| `a_sample(rel:base)` | Same pair minus the unsigned word at context +0xcc, modulo 2⁶⁴ | 64 bits |
| `a_pcm(APIN)` | Word at SP+0x60 | 32 bits |
| `sa_up_vfc` | Word at SP+0x70 | 32 bits |
| `sa_up_apcm` | Prepared r8 | 32 bits |

The original 470-byte owner starts at `0x63642fdc`. PC-relative instructions associate the report with `bgm/sfmc_bgm_output_audio.cpp` at `0x63ea671c`, source line 250, and the format at `0x63ea709c`. The test stops at the report call instruction `0x63643142`. It checks the complete 124-byte local frame, including the untouched alignment word before the first 64-bit operand. The formatter, its output and the meaning of the one-letter label remain unverified.

The entry checks the word at context +0x2bc. Four inactive values returned zero without changing the private record. At the continuation of the timing calculation, an unsigned 64-bit limit below the staged timestamp takes the early return with result one and sets the limit pair to all ones. Equal and greater limits pass that test. Seventy-two vectors include 16 equal limits and 24 comparisons with different high words.

A separate original window at `0x636430dc` calculates the relative sample position. The report-argument window at `0x636430fa` consumes that pair with independently prepared surrounding inputs. Seventy-two cases cover 30 low-word borrows and 15 full-width wraps. Starting separately at `0x63643146` after the report, the original writes the staged next sample position, increments the 64-bit counter at context +0xb8, and returns zero. Twenty-four increments wrap to zero. The test checks the final record, preserved registers and stack. Private results at intervening call boundaries are supplied explicitly. The replay establishes local numerical behavior only.

Only the singleton `h` tag advances from LOCATED to DECOMPILED. The owner and its callees receive no function credit.

## Reproduction

Use the two independent stock ILCE-6400 v2.00 extractions and the corrected index with 58,144 candidate functions. The image is 16,674,456 bytes at `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Save the scripts below in the same directory. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
python -B "$PACKET/membership.py" "$IMAGE_A" "$INDEX" b0716cbf c4b9d72e
python -B "$PACKET/membership.py" "$IMAGE_B" "$INDEX" b0716cbf c4b9d72e
```

The two receipts have SHA-256 `3b270de1a9bb64a87f47d587188086f6de73d00d2adc179b3687aaa33faf007c`. Membership also passed against the separate YC notes correction at `f378be83`.

### verify.py

```python
"""Replay local audio timing arithmetic and the eight original report operands."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
import random
from struct import pack, pack_into
import sys

from unicorn import UC_ARCH_ARM, UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE
from unicorn import UC_MEM_READ, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE, Uc
from unicorn import arm_const as arm

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
ENTRY, FORMAT, SOURCE = 0x63642fdc, 0x63ea709c, 0x63ea671c
TEXT = b"[h]a_pts, v_trans, a_trans, a_sample, a_sample(rel:base), a_pcm(APIN), sa_up_vfc, sa_up_apcm= %llx, %x, %x, %llx, %llx, %x, %x, %x"
FILE = b"bgm/sfmc_bgm_output_audio.cpp"
CTX, MEM, TOP, RETURN = 0x180000, 0x220000, 0x221000, 0x2c0000
SP = TOP - 0xa0
U32, U64 = (1 << 32) - 1, (1 << 64) - 1
R = [getattr(arm, f"UC_ARM_REG_R{i}") for i in range(13)]


def stock(path):
    image = Path(path).read_bytes()
    assert __debug__ and len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    for addr, text in [(FORMAT, TEXT), (SOURCE, FILE)]:
        assert image[addr-BASE:addr-BASE+len(text)+1] == text + b"\0"
    return image


class Replay:
    def __init__(self, image):
        self.vm = vm = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        for page in (0x63642000, 0x63643000):
            vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
            vm.mem_write(page, image[page-BASE:page-BASE+4096])
        for page in (CTX, MEM):
            vm.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
        vm.mem_map(RETURN, 4096, UC_PROT_EXEC)
        vm.hook_add(UC_HOOK_CODE, self.code)
        vm.hook_add(UC_HOOK_MEM_READ | UC_HOOK_MEM_WRITE, self.memory)

    def code(self, vm, pc, size, _):
        if pc in self.stops:
            self.stop = pc
            vm.emu_stop()
        else:
            assert any(lo <= pc < pc+size <= hi for lo, hi in self.allowed), hex(pc)

    def memory(self, _, kind, address, size, value, __):
        if MEM <= address < address + size <= TOP:
            return
        if CTX <= address < address + size <= CTX + 0x300:
            self.accesses.append(("read" if kind == UC_MEM_READ else "write", address - CTX, size))
        else:
            assert kind == UC_MEM_READ and address in (0x6364317c, 0x6364318c, 0x63643190)

    def run(self, start, stops, ranges):
        self.stop = None
        self.accesses = []
        self.stops, self.allowed = set(stops), ranges
        self.vm.emu_start(start | 1, RETURN+4, count=100)
        assert self.stop in self.stops
        return self.stop

    def init(self, gate, current, relative_base, limit, counter, video, salt):
        self.record = bytearray([salt])*0x300
        for off, fmt, value in ((0x58,"Q",current), (0xb8,"Q",counter),
                                (0xc0,"Q",limit), (0xcc,"I",relative_base),
                                (0x288,"I",video), (0x2bc,"I",gate)):
            pack_into("<"+fmt, self.record, off, value)
        vm = self.vm
        vm.mem_write(CTX, bytes(self.record))
        vm.mem_write(MEM, bytes([salt ^ 255])*4096)
        self.saved = [0x3100+i for i in range(13)]
        self.saved[0] = CTX
        for reg, value in zip(R, self.saved):
            vm.reg_write(reg, value)
        vm.reg_write(arm.UC_ARM_REG_LR, RETURN | 1)
        vm.reg_write(arm.UC_ARM_REG_SP, TOP)

    def check_return(self, expected):
        assert self.vm.reg_read(R[0]) == expected and self.vm.reg_read(arm.UC_ARM_REG_SP) == TOP
        assert [self.vm.reg_read(x) for x in R[4:12]] == self.saved[4:12]


def verify(image):
    run = Replay(image)
    vm = run.vm
    counts = Counter()
    digest = sha256()
    for gate in (0,2,0x100,0xffffffff):
        run.init(gate, 0, 0, 0, 0, 0, 0x9b)
        assert run.run(ENTRY, [RETURN], [(ENTRY,0x63642ff6),(0x63643172,0x6364317a)]) == RETURN
        run.check_return(0)
        assert run.accesses == [("read",0x2bc,4)] and vm.mem_read(CTX,0x300) == run.record
        counts["inactive_returns"] += 1

    rng = random.Random(2285)
    for current, relative_base, counter in product((0,1,0xffffffff,1<<32,0x102030405060708, U64),
                                                   (0,1,0xff00ff00,U32), (0,U32,U64)):
        stamp, video, audio, pcm, frequency, accumulated, handle = (rng.getrandbits(n) for n in (64,32,32,32,32,32,32))
        future, channel = rng.getrandbits(64), rng.getrandbits(8)
        case = counts["timing_cases"]
        if case % 9 < 5:
            stamp = (0, U32, 1<<32, U64, 1)[case % 9]
        limit = (stamp, (stamp-1)&U64, (stamp+1)&U64, U64, 0, stamp ^ (1<<63))[case%6]
        counts["equal_limits"] += int(limit == stamp)
        counts["distinct_high_words"] += int(limit >> 32 != stamp >> 32)
        counts["timing_cases"] += 1
        run.init(1, current, relative_base, limit, counter, video, 0x97)
        assert run.run(ENTRY, [0x63642ffe], [(ENTRY,0x63642ffe)]) == 0x63642ffe
        assert vm.reg_read(arm.UC_ARM_REG_SP) == SP
        # The arithmetic provider's two-word return is supplied at its continuation.
        vm.reg_write(R[0], stamp & U32)
        vm.reg_write(R[1], stamp >> 32)
        stop = run.run(0x63643002, [0x63643014, RETURN],
                       [(0x63643002,0x63643014),(0x63643162,0x63643172),(0x63643174,0x6364317a)])
        assert bytes(vm.mem_read(SP+0x48,8)) == pack("<Q",stamp)
        if limit < stamp:
            assert stop == RETURN
            run.check_return(1)
            assert run.accesses == [("read",0xc0,4),("read",0xc4,4),("write",0xc0,4),("write",0xc4,4)]
            pack_into("<Q",run.record,0xc0,U64)
            assert vm.mem_read(CTX,0x300) == run.record
            counts["past_limit"] += 1
        else:
            assert stop == 0x63643014
            assert run.accesses == [("read",0xc0,4),("read",0xc4,4)]
            counts["within_limit"] += 1

        # Independent prepared record, unconditionally exercising the report suffix.
        run.init(1,current,relative_base,limit,counter,video,0x6a)
        assert run.run(ENTRY,[0x63642ffe],[(ENTRY,0x63642ffe)]) == 0x63642ffe
        assert run.run(0x636430dc,[0x636430ec],[(0x636430dc,0x636430ec)]) == 0x636430ec
        relative = (current-relative_base)&U64
        assert (vm.reg_read(R[10]) | vm.reg_read(R[11])<<32) == relative
        assert run.accesses == [("read",0xcc,4),("read",0x58,4),("read",0x5c,4)]
        for reg,value in [(0,channel),(5,handle),(6,audio),(8,accumulated)]:
            vm.reg_write(R[reg],value)
        for off,fmt,value in [(0x48,"Q",stamp),(0x50,"Q",future),(0x60,"I",pcm),(0x70,"I",frequency)]:
            vm.mem_write(SP+off,pack("<"+fmt,value))
        expected = bytearray(vm.mem_read(SP,0x7c))
        for off,fmt,value in [(0,"I",2),(4,"I",channel if channel<128 else channel+0xffffff00),
                              (8,"I",SOURCE),(12,"I",250),(16,"I",FORMAT),
                              (0x18,"Q",stamp),(0x20,"I",video),(0x24,"I",audio),(0x28,"Q",current),
                              (0x30,"Q",relative),(0x38,"I",pcm),(0x3c,"I",frequency),(0x40,"I",accumulated)]:
            pack_into("<"+fmt,expected,off,value)
        assert run.run(0x636430fa,[0x63643142],[(0x636430fa,0x63643142)]) == 0x63643142
        assert vm.mem_read(SP,0x7c) == expected and vm.mem_read(CTX,0x300) == run.record
        assert [vm.reg_read(x) for x in R[:4]] == [handle,0x57,7,3]
        assert run.accesses == [("read",0x288,4),("read",0x58,4),("read",0x5c,4)]
        counts["report_operands"] += 1
        counts["relative_low_borrows"] += int((current & U32) < relative_base)
        counts["relative_64bit_wraps"] += int(current < relative_base)
        counts["counter_64bit_wraps"] += int(counter == U64)
        # Start a separate continuation after the unexecuted report call.
        assert run.run(0x63643146,[RETURN],[(0x63643146,0x63643162),(0x63643172,0x6364317a)]) == RETURN
        run.check_return(0)
        pack_into("<Q",run.record,0x58,future)
        pack_into("<Q",run.record,0xb8,(counter+1)&U64)
        assert vm.mem_read(CTX,0x300) == run.record
        assert run.accesses == [("write",0x58,4),("write",0x5c,4),("read",0xb8,4),("read",0xbc,4),
                                ("write",0xb8,4),("write",0xbc,4)]
        counts["counter_updates"] += 1
        digest.update(expected)
        digest.update(run.record)
    assert all(counts[k] > 0 for k in ("equal_limits","distinct_high_words","past_limit","within_limit","relative_low_borrows","relative_64bit_wraps","counter_64bit_wraps"))
    return dict(image_sha256=SHA, counts=dict(counts), transcript_sha256=digest.hexdigest())


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True))
```

### membership.py

```python
"""Check the single background-music timing format against the stock image and pinned shards."""
import json
from pathlib import Path
import sqlite3
from struct import unpack_from
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from verify import BASE, ENTRY, FILE, FORMAT, SOURCE, TEXT, stock

SHARD = "docs/avcam-map/shards/S9R_residue.json"
REFS = ("b0716cbf","c4b9d72e","f378be83")


def check(image, index, refs):
    dis = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    wanted = {0x636430fe:("ldr","r3, [pc, #0x8c]"),0x63643102:("add","r3, pc"),
              0x6364310a:("ldr","r3, [pc, #0x84]"),0x63643110:("add","r3, pc"),
              0x63643142:("bl","#0x63d5ad58")}
    for pc, operands in wanted.items():
        op, = dis.disasm(image[pc-BASE:pc-BASE+4],pc,1)
        assert (op.mnemonic,op.op_str) == operands
    for site, pool, text_addr in ((0x63643102,0x6364318c,SOURCE),(0x63643110,0x63643190,FORMAT)):
        assert (site+4+unpack_from("<I",image,pool-BASE)[0]) & 0xffffffff == text_addr

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro",uri=True) as db:
        assert db.execute("select count(*) from function").fetchone() == (58144,)
        assert db.execute("select size,region from function where va=?",(ENTRY,)).fetchall()==[(470,"code")]
        assert db.execute("select s.va,s.text from string_tag t join string s on s.va=t.string_va where t.tag=?",
                          ("h",)).fetchall()==[(FORMAT,TEXT.decode())]
        assert db.execute("select text from string where va=?",(SOURCE,)).fetchall()==[(FILE.decode(),)]
        assert db.execute("select function_va,site_va from string_ref where string_va=?",(FORMAT,)).fetchall()==[(ENTRY,0x63643110)]
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=?",
                          (0x63643142,)).fetchall()==[(ENTRY,0x63d5ad58,"bl")]
    checked={}
    for ref in refs:
        sha=subprocess.check_output(["git","rev-parse","--verify",ref+"^{commit}"],text=True).strip()
        shard=json.loads(subprocess.check_output(["git","show",sha+":"+SHARD]))
        row,=(r for r in shard["items"]["tags"] if r["tag"]=="h")
        assert (row["state"],row["strings"])==("LOCATED",1)
        assert "0x63ea709c" in row["notes"] and "0x63643142" in row["notes"]
        checked[sha]=row["state"]
    return dict(tag="h",owner=hex(ENTRY),format=hex(FORMAT),baselines=checked)


if __name__=="__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
