# E2357 — Retained exposure coefficient array and unsigned quotient

The original retained-exposure owner `0x63ba6418` calls the exact 308-byte S9R entry `0x63ba62e4` at `0x63ba79fe`, immediately after E2354's two byte coefficient stores at +0x321 and +0x322. The other indexed BL is at `0x63dbb954`. The two byte values ultimately reach copies at SP+0x14 and SP+0x18 before the array calculation. The owner also calls separate providers before the calculation and obtains a step and a first-weight ceiling. The replay supplies those prepared values at the numerical boundary. It enters at `0x63ba6350` and stops at `0x63ba6406` before the epilogue. The original local loop completes every array store. This bounded result warrants LOCATED for the exact owner.

The suffix reads three eight-byte rows from object +0x18. Each has four signed halfwords in the order sample A, phase A, sample B, phase B. The admitted fixtures use small nonnegative samples, signed phases, byte-sized divisors and first-weight ceiling, and a nonnegative step no greater than 65,536. The original already credited E1944 divider at `0x63db832e` divides four times each sample by its corresponding divisor, passing the multiplied sample through when the divisor is zero. The first quotient is additionally limited by the ceiling.

For element i from zero through 60, the original reads two signed halfwords from the packaged 1,024-entry table at `0x63e751bc`. With step S the indices are `(phase A + floor(i × floor(S/2) / 2048)) mod 1024` and `(phase B + floor(i × S / 2048)) mod 1024`. The original takes the low word of each table value times its respective weight, logically shifts each right by seven and sums them. It interprets the low halfword as signed for the encoding decision. Above 255 the output is 0x0ff. Below −255 the output is 0x1ff. Within those boundaries the output is the low nine bits of the signed result. The three 122-byte arrays are contiguous from object +0xec. The verifier compares all 183 ordered halfword stores, the whole record and the outer stack guards. The cases include exact −256/−255/−254 and 254/255/256, along with phase wrap and both pass-through divisors.

The other exact S9R entry, the 14-byte `0x63dbb684`, returns the full unsigned word quotient for nonzero divisors. A zero divisor returns zero directly. The original E2176 two-knot interpolator calls it at `0x63dbb6ac`; E2176 exercised it as a dependency and assigned grades only to the operator, recurrence and interpolator. The new replay checks both wrapper outcomes from its own entry on unsigned word inputs, including high-bit operands, and follows the stock interpolator through the original call for interior fixtures. Its endpoint cases verify no division. The wrapped unsigned divider and the interpolator receive no additional credit. The wrapper advances UNMAPPED to SPEC_READY.

Each stock extraction reproduces 84 completed suffix windows, comprising 15,372 halfword stores, 56 native wrapper returns and 15 native interpolation returns. Every fixture also runs without memory hooks or changes to guest status flags. An instruction allowlist confines both runs to original local arithmetic. Upstream provider behavior, the parent epilogue, and later consumers remain outside the proof.

## Reproduction

Run from the repository root with assertions enabled, Unicorn 2.1.4, Capstone 5.0.7, and the corrected 58,144-function SQLite index. The independent ILCE-6400 v2.00 stock extractions both contain the same 16,674,456-byte ORIL image at base `0x635c6000`, SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.

```sh
python -B "$PACKET/verify.py" "$IMAGE_A" > receipt.json
python -B "$PACKET/verify.py" "$IMAGE_B" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_A" "$INDEX" db7386ce
PYTHONPATH=. python -B "$PACKET/membership.py" "$IMAGE_B" "$INDEX" db7386ce
```

The identical receipt files have SHA-256 `cfefc4e04a663762f592c5101ad63883808a63b8b6fa917ee07c277f5460f8b5`. The observations hash to `992398d6eee383c5ff476436e09bf52061c431b8521ba7e06e44f894352d5fb0`. Both memberships also passed using the publication-time comparison ref `ae9df95c` and the regenerated index. The membership test checks all four authored function ledgers by address and confirms E2176's earlier dependency-only mention.

### verify.py

```python
"""Replay the retained-exposure coefficient array and its sibling divider."""
from collections import Counter
from hashlib import sha256
from itertools import product
import json
from pathlib import Path
from struct import pack_into, unpack_from
import sys

import unicorn as u
import unicorn.arm_const as a

BASE = 0x635c6000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
OWNER, START, STOP = 0x63ba62e4, 0x63ba6350, 0x63ba6406
DIV, ZERO_QUOTIENT, PASSTHROUGH = 0x635d9b28, 0x63dbb684, 0x63db832e
INTERP = 0x63dbb692
TABLE, POOL = 0x63e751bc, 0x63ba6414
CODE = ((START, STOP), (DIV, 0x635d9da0), (ZERO_QUOTIENT, 0x63dbb6bc),
        (PASSTHROUGH, 0x63db833e))
DATA = ((POOL, POOL+4), (TABLE, TABLE+2048))
OBJ, STACK, RETURN = 0x1d500000, 0x1d600000, 0x1d700000
SP = STACK+0x800
R = [getattr(a, f"UC_ARM_REG_R{i}") for i in range(13)]
MASK = 0xffffffff


def stock(path):
    raw = Path(path).read_bytes()
    assert __debug__ and len(raw) == 16674456 and sha256(raw).hexdigest() == SHA
    return raw


def sign16(x):
    return ((x+32768)&65535)-32768


def oracle(table, lane, gain1, gain2, limit, step):
    sample1, phase1, sample2, phase2 = lane
    weight1 = min(limit, ((sample1*4)&MASK)//gain1 if gain1 else (sample1*4)&MASK)
    weight2 = ((sample2*4)&MASK)//gain2 if gain2 else (sample2*4)&MASK
    words = []
    for i in range(61):
        first = table[(phase1 + (i*(step//2))//2048)&1023]
        second = table[(phase2 + (i*step)//2048)&1023]
        scaled = sign16((((first*weight1)&MASK)>>7) + (((second*weight2)&MASK)>>7))
        if scaled > 255:
            encoded = 255
        elif scaled < -255:
            encoded = 511
        else:
            encoded = scaled & 511
        words.append((scaled, encoded))
    return words


def verify(raw, observe):
    vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
    for page in {p for lo, hi in CODE+DATA for p in range(lo&~4095, hi, 4096)}:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
    for lo, hi in CODE+DATA:
        vm.mem_write(lo, raw[lo-BASE:hi-BASE])
    assert TABLE == (unpack_from("<I", raw, POOL-BASE)[0]+0x63ba6398)&MASK
    table = unpack_from("<1024h", raw, TABLE-BASE)
    for page in OBJ, STACK:
        vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
    stores = []
    divisors = []

    def edge(cpu, pc, size, _):
        assert any(lo <= pc and pc+size <= hi for lo, hi in CODE), hex(pc)
        if pc == DIV:
            args = tuple(cpu.reg_read(r) for r in R[:2])
            assert args[1] > 0
            divisors.append(args)

    def memory(_cpu, kind, addr, size, value, _):
        if SP-24 <= addr and addr+size <= SP+0x24:
            return
        if kind == u.UC_MEM_WRITE:
            assert size == 2 and OBJ+0xec <= addr < OBJ+0xec+366
            stores.append((addr-OBJ,value))
        else:
            assert (size == 2 and OBJ+0x18 <= addr < OBJ+0x30 or
                    any(lo <= addr and addr+size <= hi for lo, hi in DATA)), (hex(addr),size)

    vm.hook_add(u.UC_HOOK_CODE, edge)
    if observe:
        vm.hook_add(u.UC_HOOK_MEM_READ | u.UC_HOOK_MEM_WRITE, memory)
    record0 = b"\xa5"*4096
    stack0 = b"\x5a"*4096
    digest = sha256()
    direct, joined = 0, 0
    routes = Counter()
    seen = set()
    for numerator, divisor in product((0,1,15,65535,65536,0x7fffffff,0x80000001,0xffffffff),
                                      (0,1,3,17,65536,0xfffffffe,0xffffffff)):
        vm.mem_write(STACK, stack0)
        vm.reg_write(a.UC_ARM_REG_SP, SP)
        vm.reg_write(a.UC_ARM_REG_LR, RETURN|1)
        vm.reg_write(R[0], numerator)
        vm.reg_write(R[1], divisor)
        divisors.clear()
        vm.emu_start(ZERO_QUOTIENT|1, RETURN, count=500)
        expected = numerator//divisor if divisor else 0
        assert vm.reg_read(a.UC_ARM_REG_PC) == RETURN and vm.reg_read(a.UC_ARM_REG_SP) == SP
        assert vm.reg_read(R[0]) == expected
        assert divisors == ([(numerator,divisor)] if divisor else [])
        assert vm.mem_read(STACK, SP-8-STACK) == stack0[:SP-8-STACK]
        assert vm.mem_read(SP, 0x800) == stack0[0x800:]
        digest.update(f"{numerator},{divisor},{expected}\n".encode())
        direct += 1

    interpolated = 0
    for low, high, lo_y, hi_y in ((0,7,0,256),(10,20,100,365),(100,700,200,256)):
        for x in (low,low+1,(low+high)//2,high-1,high):
            vm.mem_write(STACK,stack0)
            for i, value in enumerate((x,low,high,lo_y)):
                vm.reg_write(R[i],value)
            vm.mem_write(SP,hi_y.to_bytes(4,"little"))
            vm.reg_write(a.UC_ARM_REG_SP,SP)
            vm.reg_write(a.UC_ARM_REG_LR,RETURN|1)
            divisors.clear()
            vm.emu_start(INTERP|1,RETURN,count=500)
            numerator = (x-low)*(hi_y-lo_y)
            expected = lo_y+numerator//(high-low)
            assert vm.reg_read(a.UC_ARM_REG_PC)==RETURN and vm.reg_read(a.UC_ARM_REG_SP)==SP
            assert vm.reg_read(R[0])==expected
            assert divisors==([(numerator,high-low)] if low < x < high else [])
            digest.update(f"{x},{low},{high},{lo_y},{hi_y},{expected}\n".encode())
            interpolated += 1

    configurations = ((0,0,0,0),(3,11,127,2048),(1,1,255,4096),(2,4,15,0),
                      (0,9,70,3073),(7,0,255,1301),(60,255,255,65536))
    lanes = ((10,0,40,512),(12,1023,80,997),(0,512,64,31))
    for gain1, gain2, limit, step in configurations:
        for rotation, magnitude in product((0,1,2), (1,3,31,101)):
            active = tuple((s1*magnitude, p1+(rotation-1)*255, s2*magnitude, p2+(rotation-1)*341)
                           for s1,p1,s2,p2 in lanes)
            before = bytearray(record0)
            for i, item in enumerate(active):
                pack_into("<4h", before,0x18+8*i,*item)
            vm.mem_write(OBJ,bytes(before))
            vm.mem_write(STACK,stack0)
            for i,v in ((0xc,step//2),(0x14,gain1),(0x18,gain2),(0x1c,limit)):
                vm.mem_write(SP+i, v.to_bytes(4,"little"))
            vm.reg_write(a.UC_ARM_REG_SP, SP)
            for r, value in ((4,OBJ),(5,OBJ),(6,step),(7,0)):
                vm.reg_write(R[r],value)
            stores.clear()
            divisors.clear()
            vm.emu_start(START|1, STOP, count=15000)
            assert vm.reg_read(a.UC_ARM_REG_PC) == STOP and vm.reg_read(a.UC_ARM_REG_SP) == SP
            expected_stores = []
            for i,item in enumerate(active):
                for j,(scaled,value) in enumerate(oracle(table,item,gain1,gain2,limit,step)):
                    seen.add(scaled)
                    offset = 0xec+122*i+2*j
                    expected_stores.append((offset,value))
                    pack_into("<H",before,offset,value)
                    routes["positive_clip" if scaled > 255 else "negative_clip" if scaled < -255
                           else "negative" if scaled < 0 else "nonnegative"] += 1
            assert vm.mem_read(OBJ,4096) == before, (gain1,gain2,limit,step,rotation,magnitude)
            assert not observe or stores == expected_stores
            assert vm.mem_read(STACK,SP-24-STACK) == stack0[:SP-24-STACK]
            assert vm.mem_read(SP+0x24,0x7dc) == stack0[0x824:]
            digest.update((json.dumps([gain1,gain2,limit,step,active,expected_stores,divisors],
                                      separators=(",",":"))+"\n").encode())
            joined += 1
    assert len(routes)==4
    return dict(image=SHA, direct_returns=direct, original_interpolation_returns=interpolated,
                completed_windows=joined, words=joined*183, boundaries=sorted(seen & {-256,-255,-254,-1,0,1,254,255,256}),
                encoded_routes=routes, observations_sha256=digest.hexdigest())


if __name__ == "__main__":
    raw = stock(sys.argv[1])
    result = verify(raw, True)
    assert result == verify(raw, False)
    print(json.dumps(result,sort_keys=True))
```

### membership.py

```python
"""Check exact retained-exposure owners, native edges and prior credit."""
import json
from pathlib import Path
import sqlite3
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from tools.research import avcam_shards
from verify import BASE, OWNER, SHA, ZERO_QUOTIENT, stock

ROWS = {
    OWNER: (308, ((0x63ba79fe, 0x63ba6418, "bl"), (0x63dbb954, 0x63dbb934, "bl"))),
    ZERO_QUOTIENT: (14, ((0x63dbb6ac, 0x63dbb692, "bl"),)),
}
PRIOR = "docs/evidence/2176-avcam-exposure-grid-spread-and-retained-state-updates.md"
LEDGERS = ("leaf-functions", "setting-functions", "dag-functions-1", "dag-functions-2")


def git(*args):
    return subprocess.check_output(["git", *args], text=True)


def check(raw, index, refs):
    dec = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
    def verify_call(site, destination):
        ins, = dec.disasm(raw[site-BASE:site-BASE+4],site,1)
        assert (ins.mnemonic, ins.op_str) == ("bl",f"#{destination:#x}")

    with sqlite3.connect(Path(index).resolve().as_uri()+"?mode=ro&immutable=1",uri=True) as db:
        signals = avcam_shards._signals(db)
        assert signals["meta"]["image_sha256"] == SHA and len(signals["functions"]) == 58144
        owners = avcam_shards._propagate(avcam_shards._own_domains(signals), signals)
        for va,(size,edges) in ROWS.items():
            assert owners.get(va,"9R") == "9R"
            assert db.execute("select size,region,origins from function where va=?",(va,)).fetchall()==[
                (size,"code","prologue")]
            assert db.execute("select site_va,caller_va,kind from call_edge where callee_va=? order by site_va",
                              (va,)).fetchall() == list(edges)
            for site, _, _ in edges:
                verify_call(site,va)
    for site,destination in ((0x63ba79f2,0x63dbb666),(0x63ba6366,0x63db832e),
                             (0x63ba6374,0x63db832e),(0x63dbb688,0x635d9b28)):
        verify_call(site,destination)
    refs_checked = []
    for ref in refs:
        commit = git("rev-parse",ref).strip()
        assert json.loads(git("show",f"{commit}:docs/avcam-map/denominators.json"))["function_count"]==58144
        for ledger in LEDGERS:
            rows = git("show",f"{commit}:docs/avcam-map/{ledger}.jsonl").splitlines()
            assert not any(int(str(json.loads(row)["va"]),0) in ROWS for row in rows),ledger
        for va in ROWS:
            probe = subprocess.run(["git","grep","-il",f"{va:x}",commit,"--","docs/evidence",
                                    "docs/avcam-map","docs/map/sources"],capture_output=True,text=True)
            expected = [f"{commit}:{PRIOR}"] if va == ZERO_QUOTIENT else []
            assert probe.returncode == (0 if expected else 1) and not probe.stderr
            assert probe.stdout.splitlines() == expected,(hex(va),probe.stdout)
        historical = git("show",f"{commit}:{PRIOR}")
        assert "DIV,WRAPPER=0x635d9b28,0x63dbb684" in historical
        assert "The three local mathematical contracts qualify" in historical.split("##",1)[0]
        assert f"{ZERO_QUOTIENT:#x}" not in historical.split("##",1)[0]
        refs_checked.append(commit)
    return dict(image=SHA, shard="S9R", rows={hex(va):spec[0] for va,spec in ROWS.items()},
                refs=refs_checked)


if __name__ == "__main__":
    print(json.dumps(check(stock(sys.argv[1]),sys.argv[2],sys.argv[3:] or ["db7386ce"]),sort_keys=True))
```
