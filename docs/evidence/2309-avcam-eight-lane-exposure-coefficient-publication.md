# E2309 — Eight-lane exposure coefficient publication

The original EC exposure caller at `0x63bc7668`, established by E2182, calls the 952-byte S9R coefficient routine `0x63bc71c8` directly at `0x63bc7680` and through the 48-byte S9R adapter `0x63dbfb5a` at `0x63bc78ae`. At those sites the same coefficient record in r4 is passed in r1 and r2 respectively. A separate original BL at `0x63bc7a24` reaches the E2172 exposure-grid processing owner. The verifier replays the two new exact indexed entries. The caller relationship is established statically.

The original branch table maps selectors 0 and 2–8 to lanes 0–7. Each tested route copies one unsigned word from record offset `4*lane` to `0xb26+4*lane`. The table mode is the byte at `+0xb0d`. The original two admitted stock table rows at `0x63e7ed8a` are unsigned halfwords.

| Mode | Stock weights by lane |
| --- | --- |
| 0 | 0, 0, 0, 0, 1, 0, 0, 0 |
| 1 | 0, 0, 1, 4, 16, 0, 0, 0 |

The chosen weight is written at `0xb16+2*lane`. Mode one then explicitly stores halfwords 1 and 4 at `+0xb1a` and `+0xb1c` on every admitted lane. Those fixed writes overlap lane 2 and lane 3 weights and can alter pre-existing values there even when another lane is selected. The instructions reload the effective selected weight from the record.

The original reads the accumulator through the unchanged image slot `0x645ac434` and overwrites the word at `0x6416fff4` with the low 32 bits of the selected amount multiplied by the effective weight. For these single-lane routes the initial word has no effect. A nonzero weight selects unsigned division of the low product by that weight. With a zero stock weight the weighted result is zero and the weighted division is skipped. The original publishes the weighted word at `+0xb12` and the unweighted word at `+0xb0e` through interleaved byte stores. The unweighted division has divisor one. The high byte of the unweighted value survives in r0 on return.

The adapter sets selector zero regardless of incoming r0. It uses the same original numerical record and reconstructs the published unweighted word. It writes the word at output offsets `+0x10` and `+8` in that order and returns with the same r0 high byte. Its two supported modes share a zero lane-zero weight and still differ in the mode-one fixed writes. The replay checks the exact native read of the two stock weight bytes, arguments to the original positive divisions, full ordered stores, complete result record bytes, neighboring accumulator words, SP, and preserved r4–r11.

Each extraction completes 192 direct native returns and 24 native adapter returns, with 264 actual positive-divisor calls. Twelve sets vary the unsigned lane amounts and prior accumulator. Larger synthetic unsigned amounts discriminate low-word product wrap at weight 16 and weight 4. These are private numerical test values whose physical exposure interpretation is outside scope. Selector 1, out-of-table selectors and other table modes are held. The adapter specification applies to both admitted modes on disjoint aligned records. No upstream calibration producer, physical exposure response, or selector-1 endpoint is claimed.

`0x63bc71c8` advances UNMAPPED to DECOMPILED. `0x63dbfb5a` advances UNMAPPED to SPEC_READY for its fixed-selector publication in the stated domain. The prior S9R MMIO-page cleanup mentions `0x63bc71c8` only to identify the instruction halfword inside a false page reference. It explicitly leaves the meaning of the code open. The membership verifier checks that exact exception, the two separate indexed spans, 23 and three incoming original BLs respectively, and the absence of prior graded rows. No new credit applies to the callers or divider. With a 58,144-function denominator, the weighted dashboard gain is approximately 0.000826 percentage points.

## Reproduction

Save the two Python blocks together in `PACKET`. Run from the repository root with assertions, Unicorn 2.1.4, Capstone 5.0.7 and the corrected 58,144-function SQLite index. Each independent stock ILCE-6400 v2.00 extraction supplies the 16,674,456-byte ORIL image at `0x635c6000` with SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. The accumulator page is made writable only in the isolated replay with exact store restrictions. The original pointer slot, branch table, divider and stock weights remain unmodified.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$AVCAM_INDEX" 34fad715
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$AVCAM_INDEX" 34fad715
```

Each 12,983-byte receipt has SHA-256 `9cccd99d8f418fa5a4d0589fe86343934d531884d6b29459e6835c3c41d828a5`. Membership defaults to pre-credit revisions `34fad715` and `da9e8bb3`. Optional revision arguments can select equivalent pre-credit snapshots with the same evidence inventory.

### verify.py

```python
"""Replay the original EC coefficient and two-word publication on private records."""
import hashlib
import json
from pathlib import Path
import struct
import sys

from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC
from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_READ, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn.arm_const import (
    UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R4, UC_ARM_REG_R5,
    UC_ARM_REG_R6, UC_ARM_REG_R7, UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10,
    UC_ARM_REG_R11, UC_ARM_REG_SP, UC_ARM_REG_PC, UC_ARM_REG_LR,
)

BASE, SHA = 0x635c6000, "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
GRID, ADAPTER, DIV = 0x63bc71c8, 0x63dbfb5a, 0x635d9b28
TABLE, SLOT, ACC = 0x63e7ed8a, 0x645ac434, 0x6416fff4
REC, OUT, STACK, STOP = 0x21000000, 0x21001000, 0x21002000, 0x21004000
CALLEE = (UC_ARM_REG_R4, UC_ARM_REG_R5, UC_ARM_REG_R6, UC_ARM_REG_R7,
          UC_ARM_REG_R8, UC_ARM_REG_R9, UC_ARM_REG_R10, UC_ARM_REG_R11)
WEIGHTS = ((0, 0, 0, 0, 1, 0, 0, 0), (0, 0, 1, 4, 16, 0, 0, 0))
MASK = 0xffffffff
CODE = ((GRID, 0x63bc71dc), (0x63bc71ee, 0x63bc721c),
        (0x63bc730a, 0x63bc744e), (0x63bc7452, 0x63bc7572),
        (ADAPTER, ADAPTER+48), (DIV, 0x635d9d7a))


def stock(path):
    raw = Path(path).read_bytes()
    assert len(raw) == 16674456 and hashlib.sha256(raw).hexdigest() == SHA
    return raw


def u32(value):
    return struct.pack("<I", value)


def span(addr, size, lo, hi):
    return lo <= addr <= addr+size <= hi


def source(raw):
    def word(addr):
        return struct.unpack_from("<I", raw, addr-BASE)[0]

    base = (0x63bc71d4+word(0x63bc7574)) & MASK
    assert base == 0x645a21e4 and base+word(0x63bc7578) == SLOT
    assert word(SLOT)+0x1cac == ACC
    assert (0x63bc7480+word(0x63bc757c)) & MASK == TABLE
    assert struct.unpack_from("<16H", raw, TABLE-BASE) == WEIGHTS[0]+WEIGHTS[1]
    assert [0x63bc71dc+2*x for x in struct.unpack_from("<9H", raw, 0x63bc71dc-BASE)] == [
        0x63bc71ee, 0x63bc721c, 0x63bc730a, 0x63bc7338, 0x63bc7366,
        0x63bc7394, 0x63bc73c2, 0x63bc73f0, 0x63bc741e,
    ]


def run(vm, selector, mode, amounts, prior, adapter):
    lane = selector-int(selector != 0)
    weight = WEIGHTS[mode][lane]
    amount = amounts[lane]
    before = bytearray(b"\xa5"*0xb50)
    before[:32] = struct.pack("<8I", *amounts)
    before[0xb0d] = mode
    after = bytearray(before)
    expected = []

    def store_bytes(offset, data):
        after[offset:offset+len(data)] = data
        expected.extend((REC+offset+i, 1, item) for i, item in enumerate(data))

    store_bytes(0xb26+4*lane, u32(amount))
    store_bytes(0xb16+2*lane, struct.pack("<H", weight))
    if mode == 1:
        store_bytes(0xb1a, b"\x01\0\x04\0")
    effective = struct.unpack_from("<H", after, 0xb16+2*lane)[0]
    product = amount*effective & MASK
    expected.append((ACC, 4, product))
    weighted = product//effective if effective else 0
    w, t = u32(weighted), u32(amount)
    for offset, byte in zip((0xb12,0xb13,0xb0e,0xb14,0xb15,0xb0f,0xb10,0xb11),
                            (w[0],w[1],t[0],w[2],w[3],t[1],t[2],t[3])):
        store_bytes(offset, bytes([byte]))
    output = bytearray(b"\x5a"*32)
    if adapter:
        for offset in (16,8):
            output[offset:offset+4] = t
            expected.append((OUT+offset,4,amount))

    actual, divisions, table_reads = [], [], []
    vm.mem_write(REC, bytes(before))
    vm.mem_write(OUT, b"\x5a"*32)
    vm.mem_write(ACC, u32(prior))
    vm.mem_write(ACC-4,b"\x7b"*4)
    vm.mem_write(ACC+4,b"\xb7"*4)
    sp = STACK+0xff0
    vm.reg_write(UC_ARM_REG_SP,sp)
    vm.reg_write(UC_ARM_REG_LR,STOP|1)
    preserved = [0x40302010+i*0x10101 for i in range(8)]
    for reg, value in zip(CALLEE,preserved):
        vm.reg_write(reg,value)
    vm.reg_write(UC_ARM_REG_R0,0x1234 if adapter else selector)
    vm.reg_write(UC_ARM_REG_R1,OUT if adapter else REC)
    vm.reg_write(UC_ARM_REG_R2,REC if adapter else 0xabba)

    def dispatch(uc,pc,size,_):
        assert any(span(pc,size,*interval) for interval in CODE), hex(pc)
        if pc == DIV:
            divisions.append((uc.reg_read(UC_ARM_REG_R0),uc.reg_read(UC_ARM_REG_R1)))

    reads = ((ACC,ACC+4), (0x63bc71dc,0x63bc71ee), (0x63bc7574,0x63bc7580), (SLOT,SLOT+4),
             (TABLE+mode*16+lane*2,TABLE+mode*16+lane*2+2), (REC,REC+32),
             (REC+0xb0d,REC+0xb46))
    writes = ((REC+0xb0e,REC+0xb46), (OUT+8,OUT+12),(OUT+16,OUT+20),(ACC,ACC+4))
    def memory(uc,access,addr,size,value,_):
        if span(addr,size,sp-0x100,sp):
            return
        if access == UC_MEM_WRITE:
            assert any(span(addr,size,*interval) for interval in writes), (hex(addr),size)
            actual.append((addr,size,value & ((1<<(size*8))-1)))
        else:
            assert any(span(addr,size,*interval) for interval in reads), (hex(addr),size)
            if TABLE <= addr < TABLE+32:
                table_reads.append((addr,size))

    hooks = [vm.hook_add(UC_HOOK_CODE,dispatch), vm.hook_add(UC_HOOK_MEM_READ|UC_HOOK_MEM_WRITE,memory)]
    vm.emu_start((ADAPTER if adapter else GRID)|1, STOP, count=3000)
    for hook in hooks:
        vm.hook_del(hook)
    assert vm.reg_read(UC_ARM_REG_PC) == STOP and vm.reg_read(UC_ARM_REG_SP) == sp
    assert [vm.reg_read(reg) for reg in CALLEE] == preserved
    assert vm.reg_read(UC_ARM_REG_R0) == amount >> 24
    assert divisions == ([(product,effective)] if effective else [])+[(amount,1)]
    assert table_reads == [(TABLE+16*mode+lane*2,1),(TABLE+16*mode+lane*2+1,1)]
    assert actual == expected, (selector,mode,actual,expected)
    assert bytes(vm.mem_read(REC,len(after))) == after
    assert bytes(vm.mem_read(OUT,len(output))) == output
    assert bytes(vm.mem_read(ACC-4,12)) == b"\x7b"*4+u32(product)+b"\xb7"*4
    return [selector,mode,adapter,lane,amount,prior,effective,product,weighted,divisions]


def verify(raw):
    source(raw)
    vm = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    vm.mem_map(BASE,(len(raw)+4095)&~4095,UC_PROT_READ|UC_PROT_EXEC)
    vm.mem_write(BASE,raw)
    vm.mem_protect(ACC&~4095,4096,3)
    vm.mem_map(REC,0x4000,3)
    observations = []
    for mode in range(2):
        for family in range(12):
            amounts = [17+index*0x23457+family*0x123457+(index+3)*(family+7)**2 for index in range(8)]
            if family == 10:
                amounts = [0x0ffe1200+7*index for index in range(8)]
            if family == 11:
                amounts = [0x20000300+13*index for index in range(8)]
            for selector in (0,2,3,4,5,6,7,8):
                observations.append(run(vm,selector,mode,amounts,0x56a10000+family,False))
            observations.append(run(vm,0,mode,amounts,0xa1234500+family,True))
    return dict(image=SHA,core_returns=192,adapter_returns=24,
                division_calls=sum(len(row[-1]) for row in observations),
                observations=observations)


if __name__ == "__main__":
    print(json.dumps(verify(stock(sys.argv[1])),sort_keys=True,separators=(",",":")))
```

### membership.py

```python
"""Authenticate the two exact EC numerical rows and prior accounting."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB

from tools.research import avcam_shards
from verify import ADAPTER, BASE, GRID, SHA, source, stock

REFS = ("34fad715", "da9e8bb3")
SHARD = "docs/avcam-map/shards/S9R_residue.json"
E2172 = "docs/evidence/2172-avcam-ec-grid-decoding-and-weighted-exposure-coefficients.md"
E2182 = "docs/evidence/2182-avcam-exposure-grid-coefficient-scale-and-status.md"
ROWS = {GRID: 952, ADAPTER: 48}
PARENT = 0x63bc7668
EDGES = {
    GRID: {0x63bc7580: (0x63bc7592,0x63bc75ac,0x63bc7610,0x63bc7630),
           PARENT: (0x63bc7680,0x63bc76ac,0x63bc76d2,0x63bc76f8,0x63bc771e,0x63bc7744,
                    0x63bc776a,0x63bc7790,0x63bc77b6,0x63bc7856,0x63bc795a,0x63bc79ea,
                    0x63bc7a5a,0x63bc7a88,0x63bc7b22,0x63bc7b56,0x63bc7c10,0x63bc7c48),
           ADAPTER: (0x63dbfb64,)},
    ADAPTER: {0x63bb25c0: (0x63bb2622,), PARENT: (0x63bc78ae,), 0x63dbd7e8: (0x63dbd836,)},
}


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def check(raw, index, refs):
    source(raw)
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB)

    def op(pc):
        ins, = decoder.disasm(raw[pc-BASE:pc-BASE+4],pc,1)
        return ins.mnemonic, ins.op_str

    assert op(0x63bc7a24) == ("bl", "#0x63bc7cf4")
    assert op(0x63bc7678) == ("mov", "r1, r4")
    assert op(0x63bc78a8) == ("mov", "r2, r4")
    assert op(0x63bc78ac) == ("mov", "r1, r5")
    relative = Path(index).resolve().as_uri()+"?mode=ro&immutable=1"
    with sqlite3.connect(relative, uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals),signals)
        for address, size in ROWS.items():
            assert owners.get(address, "9R") == "9R"
            assert db.execute("select size,region,origins from function where va=?",(address,)).fetchall() == [
                (size,"code","prologue")]
            rows = sorted((site, parent, "bl") for parent, sites in EDGES[address].items() for site in sites)
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (address,)).fetchall() == rows
            assert all(op(site) == ("bl",f"#{address:#x}") for site, _, _ in rows)
        assert db.execute("select caller_va,callee_va,kind from call_edge where site_va=0x63bc7a24").fetchall() == [
            (PARENT,0x63bc7cf4,"bl")]
    checked = []
    for ref in refs:
        sha = git("rev-parse",ref).strip()
        assert "`0x63bc7668`" in git("show",f"{sha}:{E2182}")
        assert "`0x63bc7cf4`" in git("show",f"{sha}:{E2172}")
        for kind in ("leaf-functions","setting-functions"):
            data = git("show",f"{sha}:docs/avcam-map/{kind}.jsonl")
            assert all(int(str(json.loads(line)["va"]),0) not in ROWS for line in data.splitlines())
        mentions = git("grep","-inE", "63bc71c8|63dbfb5a", sha, "--",
                       "docs/evidence","docs/avcam-map","docs/map/sources").splitlines()
        assert len(mentions) == 1
        name,_,note = mentions[0].split(":",3)[1:]
        assert name == SHARD
        assert "Not an MMIO page" in note and "Phase 0 function start 0x63bc71c8" in note
        assert "Not established: the purpose of the code around 0x63bc722c." in note
        assert note.lower().count("63bc71c8") == 1 and "63dbfb5a" not in note.lower()
        checked.append(sha)
    return dict(image=SHA, indexed_sizes={hex(k):v for k,v in ROWS.items()},
                incoming_bl={hex(k):sum(map(len,v.values())) for k,v in EDGES.items()}, refs=checked)


if __name__ == "__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or REFS),sort_keys=True))
```
