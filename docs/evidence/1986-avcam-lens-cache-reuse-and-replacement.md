# E1986 — Lens record reuse and replacement

The stock ILCE-6400 v2.00 ORIL is 16,674,456 bytes at base 0x635c6000,
SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`.
The corrected 58,144-row index places two exact prologues in S9R.

| Original entry | Indexed size | Incoming original BL sites | Proposed grade |
| --- | ---: | --- | --- |
| 0x6383a210 | 224 | 0x63836bde, 0x63860f82, 0x63ce5b52, 0x63cfdd32 | DECOMPILED |
| 0x63860e30 | 64 | 0x6383a2ae, 0x63860eec | SPEC_READY |

[E1981](1981-avcam-complete-stock-lens-labels-and-aperture.md)
established original name composition and numeric output fields.
[E1982](1982-avcam-lens-cache-label-publication.md) verified publication
for key 20 on a cache miss with the stock T4.5 or generated label and
credited the T4.5 tag. The two functions were not graded there. This
follow-up verifies the cache-hit predicate and the complete direct
replacement helper in its local record domain.

## Cache reuse and publication

The original 0x6383a210 reads the cache-valid byte at 0x6448842f.
When it is nonzero, the parent compares the eight payload bytes at
0x64488427 with the incoming payload in order. A first differing byte
skips the remaining byte comparisons and the key read. With all eight
matching, the parent reads the cached halfword key at 0x6458df1a.
A matching key gives a hit. A zero marker, differing payload byte, or
different key gives a miss.

On a miss the original copies the incoming payload into the raw cache,
invokes the original lookup at 0x6383a290 against the record at
0x642fbf28, and sets the valid byte to one. On a hit it preserves the
incoming valid value and does not rewrite the raw cache or invoke the
lookup. The corpus independently varies every payload byte, the cached
key and marker. It crosses the named and generated lookup routes and
the 98 stock keys. The original publication at 0x6383a2b6 stores the
completed cache pointer. A second store publishes the raw-cache pointer
and a halfword store records the incoming key.

On both hit and miss, the original 0x63d128c4 predicate executes
without substitution. The replay fixes the prerequisite word at
0x642f3c04 to 18. It tests the later status word at 0x642fedec with
zero and each value from 0xf0 through 0xf5. The four values
0xf1 through 0xf4 disable the predicate. When enabled, a word of one
at 0x6453964c reaches the replacement helper. A second enable byte
within that helper selects the copy. The tests cover both decisions,
the entire 96-byte cache and its surrounding canaries. The parent
returns the predicate value when it skips the helper. It otherwise
returns the helper's result, zero or the cached label destination.
Other prerequisite inputs and their producers remain open. This
bounds the parent grade to DECOMPILED.

Four consecutive original calls also reuse the native cache without
resetting it between steps. The first miss publishes the stock
`135mm F2.8 [T4.5] STF`. The second call hits and replaces the label
with `Replacement`. The third hits with replacement disabled and
preserves `Replacement`. The fourth changes the payload, misses,
and publishes the native generated `135mm F2.8 STF`. This checks that
disabling replacement leaves the cached bytes intact until a new
lookup populates them.

## Complete direct replacement helper

The original entry 0x63860e30 examines type 0x3f through 0x63855f80,
which reads byte 0x6448b348. For zero, the helper returns zero
without loading the provider pointer or touching the destination.
For nonzero, it resolves the original pointer slot at 0x642fe7b8,
reads the prepared provider pointer from it, and reaches the original
Thumb-to-ARM branch at 0x639c0010. The stock ARM copy at 0x63ab8098
copies exactly 64 bytes from provider +0x17b to the destination in
r0 and returns that destination. The independent original entries
vary the complete enable-byte domain, including 0, 1 and 255.
The claim admits the tested nonoverlapping buffers, with a readable padded provider
record around its 64-byte label and a writable 64-byte destination. Pointer population and other
address layouts are outside the fixture. The stock image word for
the provider slot is zero. No live producer, UI presentation or
physical behavior follows from staged provider data. The complete
local helper supports SPEC_READY. No new tag, shared copy or
formatter grade is proposed.

## Reproduction and membership

Save the `verify.py` Python block from E1981 as `lens_names.py` and
the `verify.py` Python block from E1982 as `lens_publication.py`.
Place them alongside this record's `verify.py` and `membership.py`.
Use Python, Unicorn 2.1.4, Capstone 5.0.7, the pinned ORIL extractions
and the corrected first-party SQLite index. Run membership from the
repository root. Its optional additional arguments are prior
address-bearing proposal ledgers.

```sh
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/verify.py" "$ORIL_IMAGE" > receipt.json
PYTHONDONTWRITEBYTECODE=1 python "$PACKET/verify.py" "$ORIL_REEXTRACTED_IMAGE" > receipt-repeat.json
cmp receipt.json receipt-repeat.json
PYTHONPATH=. PYTHONDONTWRITEBYTECODE=1 python "$PACKET/membership.py" "$ORIL_IMAGE" "$AVCAM_INDEX"
```

Membership confirms all six indexed incoming BLs, original literal
resolutions, the native interworking tail and the one canonical T4.5
format. Main e888e0ba, #405 cc093fa6, #407 584d1cb7, #408 ae55da4a and
166 earlier proposals show no prior function grade for these entries.
E1982's tag attribution is retained.

The two independent stock extractions produced matching receipts.
Each replay has 538 independent publisher returns (6 hits with
replacement, 146 hits retaining the label, 58 misses with replacement,
328 misses without replacement), 256 direct replacement-helper returns,
and the four consecutive native calls above. The full receipt SHA-256
is `2bca4e122514de81126adb1aeb1ab8c8f763e126bb9e6c4307fb685cfafa10c4`.

### verify.py

```python
"""Verify reuse of a stock lens record and its optional 64-byte label."""
from collections import Counter
from hashlib import sha256
import json
from struct import pack
import sys

import unicorn as u
from unicorn import arm_const as arm
from lens_names import INIT, LOCALE, ORDER, PAYLOAD, R, RET, SCRATCH, SP, display, fraction_bytes, stock
from lens_publication import (AUX_CTX, CACHE, CACHE_KEY, CACHE_RAW, INPUT, PROVIDER,
                              PROVIDER_SLOT, PUBLISH, PUB_OUT, REPLACE, Route, TYPE_ENABLE)

STAMP = bytes((17 + 3 * i) % 256 for i in range(96))
ALTERNATE = b"Replacement\0" + bytes(range(52))
SUPPORTED = (PUBLISH, REPLACE)
GATE = 0x6383a2a0


class LensCache(Route):
    def __init__(self, data):
        super().__init__(data)
        self.cpu.hook_add(u.UC_HOOK_CODE, self.trace, begin=GATE, end=GATE)
        self.cpu.hook_add(u.UC_HOOK_MEM_READ, self.read_label)

    def read_label(self, cpu, kind, va, size, value, _):
        for name, start, length in (("cached payload", CACHE_RAW, 8), ("cached key", CACHE_KEY, 2),
                                    ("provider holder", PROVIDER_SLOT, 4), ("source label", PROVIDER + 0x17b, 64)):
            if name.startswith("cached ") and not 0x6383a230 <= cpu.reg_read(arm.UC_ARM_REG_PC) <= 0x6383a274:
                continue
            self.reads[name].extend(range(max(va-start,0),min(va+size-start,length)))

    def call(self, entry, args):
        assert entry in SUPPORTED
        self.path, self.public_writes, self.writes = [], [], []
        self.entries, self.handoffs, self.named_copy, self.side = [], [], [], set()
        self.reads = {name: [] for name in ("cached payload","cached key","provider holder","source label")}
        saved = [0x52001200 + i for i in range(8)]
        for reg, value in zip(R, [*args, *saved], strict=True):
            self.cpu.reg_write(reg, value)
        self.cpu.reg_write(arm.UC_ARM_REG_SP, SP)
        self.cpu.reg_write(arm.UC_ARM_REG_LR, RET | 1)
        self.cpu.emu_start(entry | 1, RET, count=60000)
        assert self.cpu.reg_read(arm.UC_ARM_REG_PC) == RET
        assert self.cpu.reg_read(arm.UC_ARM_REG_SP) == SP
        assert [self.cpu.reg_read(reg) for reg in R[4:]] == saved
        return self.cpu.reg_read(R[0])

    def state(self, raw, cached, cached_key, valid, level, enabled, status):
        cpu = self.cpu
        for va, size in ((LOCALE,54),(INIT,8),(SCRATCH,21)):
            cpu.mem_write(va,self.original(va,size))
        for va, buf in ((CACHE-8,b"\xa5"*8+STAMP+b"\x5a"*8),(CACHE_RAW,cached+bytes([valid])),
                        (CACHE_KEY,pack("<H",cached_key)),(PAYLOAD,raw),(PUB_OUT,bytes(4)),
                        (INPUT,pack("<I",PAYLOAD)),(ORDER,pack("<I",level)),(TYPE_ENABLE,bytes([enabled])),
                        (0x642f3c04,pack("<I",18)),(AUX_CTX,pack("<I",status)),
                        (PROVIDER_SLOT,pack("<I",PROVIDER)),(PROVIDER+0x17b,ALTERNATE)):
            cpu.mem_write(va,buf)

    def publisher(self, key, raw, cached_key, cached, valid, level, enabled, status=0):
        self.state(raw,cached,cached_key,valid,level,enabled,status)
        ret = self.call(PUBLISH,(PUB_OUT,INPUT,key,0))
        hit = bool(valid and raw == cached and key == cached_key)
        eligible = not 0xf1 <= status <= 0xf4
        consult_provider = eligible and level == 1
        replace = consult_provider and enabled != 0
        names = [row[0] for row in self.path]
        assert names == [PUBLISH,*([] if hit else [0x6383a290]),GATE,
                         *([0x6383a2ae,REPLACE] if consult_provider else []),
                         *([0x639c0010] if replace else []),0x6383a2b2]
        assert self.reads["cached key"] == ([0,1] if valid and raw==cached else [])
        prefix_len = next((i+1 for i,(a,b) in enumerate(zip(raw,cached)) if a!=b),8)
        assert self.reads["cached payload"] == (list(range(prefix_len)) if valid else [])
        gate, = [row for row in self.path if row[0] == GATE]
        assert gate[1] == int(eligible)
        expected_return = (CACHE+32 if replace else 0) if consult_provider else int(eligible)
        assert ret == expected_return
        expected = bytearray(STAMP)
        if not hit:
            matched = None if any(raw) else self.rows.get(key if key < 4096 else key//10)
            chosen = raw if any(raw) else matched[2] if matched else bytes(8)
            name = self.cstring(matched[1]) if matched and matched[1] else display(chosen)
            expected[:32] = fraction_bytes(chosen)[0]
            expected[32:33+len(name)] = name + b"\x00"
        if replace:
            expected[32:] = ALTERNATE
        self.check_record(expected,replace)
        assert bytes(self.cpu.mem_read(PUB_OUT,8)) == pack("<II",CACHE,CACHE_RAW)
        assert bytes(self.cpu.mem_read(CACHE_RAW,9)) == raw+bytes([valid if hit else 1])
        assert bytes(self.cpu.mem_read(CACHE_KEY,2)) == pack("<H",key)
        if hit:
            cache_writes = [w for w in self.public_writes if CACHE <= w[0] < CACHE+96]
            assert bool(cache_writes)==replace
            assert not any(CACHE_RAW <= w[0] <= CACHE_RAW+8 for w in self.public_writes)
        return [key,raw.hex(),cached_key,cached.hex(),valid,level,enabled,hit,replace,ret,
                status,sha256(expected).hexdigest(),self.public_writes]

    def check_record(self, expected, replace):
        assert bytes(self.cpu.mem_read(CACHE-8,112)) == b"\xa5"*8+expected+b"\x5a"*8
        assert bool(self.reads["provider holder"]) == bool(replace)
        assert sorted(set(self.reads["source label"])) == (list(range(64)) if replace else [])

    def consecutive_calls(self):
        """Retain the preceding native state while refreshing caller-owned input slots."""
        self.state(bytes(8),bytes(8),20,0,0,0,0)
        values = []
        named = self.cstring(self.rows[20][1])
        generated = display(self.rows[20][2])
        for raw, level, enabled, lookup, replacement, label in (
            (bytes(8),0,0,True,False,named),
            (bytes(8),1,1,False,True,b"Replacement"),
            (bytes(8),1,0,False,False,b"Replacement"),
            (self.rows[20][2],0,0,True,False,generated),
        ):
            self.cpu.mem_write(INPUT,pack("<I", PAYLOAD))
            self.cpu.mem_write(PAYLOAD,raw)
            self.cpu.mem_write(ORDER,pack("<I",level))
            self.cpu.mem_write(TYPE_ENABLE,bytes([enabled]))
            self.call(PUBLISH,(PUB_OUT,INPUT,20,0))
            path = [event[0] for event in self.path]
            assert (0x6383a290 in path)==lookup
            assert (0x639c0010 in path)==replacement
            assert bytes(self.cpu.mem_read(CACHE+32,64)).split(bytes(1))[0]==label
            assert bytes(self.cpu.mem_read(PUB_OUT,8))==pack("<II",CACHE,CACHE_RAW)
            values.append(label.decode("ascii"))
        return values

    def direct(self, enabled):
        self.state(bytes(8),bytes(8),20,0,0,enabled,0)
        ret = self.call(REPLACE,(CACHE+32,0,0,0))
        self.check_record(STAMP[:32]+ALTERNATE if enabled else STAMP,enabled)
        assert ret == (CACHE+32 if enabled else 0)
        assert not any(self.reads[name] for name in ("cached payload","cached key"))
        return [enabled,ret,self.public_writes]


def main(path):
    vm = LensCache(stock(path))
    raw = vm.rows[20][2]
    contexts = []
    for valid in (0,1,255):
        for level in (0,1,2):
            for enabled in (0,1,255):
                contexts.extend([(20,raw,20,raw,valid,level,enabled),(20,raw,21,raw,valid,level,enabled)])
                for index in range(8):
                    different = bytearray(raw)
                    different[index] ^= 0x11
                    contexts.append((20,raw,20,bytes(different),valid,level,enabled))
    for key in sorted(vm.rows):
        for valid in (0,1):
            contexts.append((key,bytes(8),key,bytes(8),valid,0,0))
    for status in range(0xf0,0xf6):
        for valid in (0,1):
            for level in (0,1,2):
                for enabled in (0,1):
                    contexts.append((20,raw,20,raw,valid,level,enabled,status))
    records = [vm.publisher(*args) for args in contexts]
    direct = [vm.direct(x) for x in range(256)]
    counts = Counter(("hit" if r[7] else "miss")+(" with replacement" if r[8] else " without replacement") for r in records)
    digest = sha256(json.dumps([records,direct],separators=(",",":")).encode()).hexdigest()
    print(json.dumps(dict(publisher=len(records),replacement_helper=len(direct),paths=counts,consecutive_calls=vm.consecutive_calls(),case_sha256=digest),sort_keys=True,indent=2))


if __name__ == "__main__":
    main(sys.argv[1])
```

### membership.py

```python
"""Verify the stock lens-cache functions, direct callers and literal identities."""
from hashlib import sha256
import json
from pathlib import Path
import re
from struct import unpack_from
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from tools.research import avcam_shards

BASE, SIZE = 0x635c6000, 16_674_456
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
PUBLISH, REPLACE = 0x6383a210, 0x63860e30
ROWS = {PUBLISH:224, REPLACE:64}
INCOMING = {
    PUBLISH: ((0x63836bde,0x63835cb8),(0x63860f82,0x63860f10),
              (0x63ce5b52,0x63ce5a8e),(0x63cfdd32,0x63cfdd0e)),
    REPLACE: ((0x6383a2ae,PUBLISH),(0x63860eec,0x63860e70)),
}
PIC = (
    (0x6383a21e,0x6383a220,"r3",0x6448842f),
    (0x6383a22a,0x6383a22e,"r3",0x64488427),
    (0x6383a270,0x6383a272,"r3",0x6458df1a),
    (0x6383a288,0x6383a28e,"r0",0x642fbf28),
    (0x6383a2a8,0x6383a2aa,"r0",0x642fbf28),
    (0x6383a2b2,0x6383a2b4,"r3",0x642fbf28),
    (0x638604f8,0x638604fa,"r0",0x6453964c),
    (0x63860e34,0x63860e38,"r4",0x645a21e4),
    (0x63855f84,0x63855f86,"r3",0x6448b309),
)


def verify(image,index,prior):
    assert __debug__ and len(image)==SIZE and sha256(image).hexdigest()==SHA
    thumb=Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    arm=Cs(CS_ARCH_ARM,CS_MODE_ARM)

    def instruction(va,decoder=thumb):
        insn=next(decoder.disasm(image[va-BASE:va-BASE+4],va))
        return insn.mnemonic,insn.op_str

    def word(va):
        return unpack_from("<I",image,va-BASE)[0]

    for load,add,reg,address in PIC:
        mnemonic,operand=instruction(load)
        assert mnemonic=="ldr" and operand.startswith(f"{reg}, [pc, #")
        pool=((load+4)&~3)+int(operand.rsplit("#",1)[1][:-1],0)
        assert instruction(add)==("add",f"{reg}, pc")
        assert (word(pool)+add+4)&0xffffffff==address
    assert 0x645a21e4+word(0x63860e60)==0x645a9088
    assert word(0x645a9088)==0x642fe7b8 and word(0x642fe7b8)==0
    assert instruction(0x6383a290)==("bl","#0x63d12326")
    assert instruction(0x6383a29c)==("bl","#0x63d128c4")
    assert instruction(0x63860e54)==("b.w","#0x639c0010")
    assert instruction(0x639c0010)==("bx","pc")
    assert instruction(0x639c0014,arm)==("b","#0x63ab8098")

    with avcam_shards._connect(index) as db:
        data=avcam_shards._signals(db)
        owners=avcam_shards._propagate(avcam_shards._own_domains(data),data)
        assert data["meta"]["image_sha256"]==SHA and len(data["functions"])==58144
        for entry,size in ROWS.items():
            assert owners.get(entry,"9R")=="9R"
            assert db.execute("SELECT size,region,origins FROM function WHERE va=?",(entry,)).fetchall()==[
                (size,"code","prologue")
            ]
            assert db.execute(
                "SELECT site_va,caller_va,kind FROM call_edge WHERE callee_va=? ORDER BY site_va",(entry,)
            ).fetchall()==[(site,caller,"bl") for site,caller in INCOMING[entry]]
            for site,_ in INCOMING[entry]:
                assert instruction(site)==("bl",f"#{entry:#x}")
        assert db.execute("SELECT string_va FROM string_tag WHERE tag='T4.5'").fetchall()==[(0x63f0140c,)]

    matcher=re.compile(
        r"(?<!\w)(?:"+"|".join(form for va in ROWS for form in (hex(va),str(va)))+r")(?!\w)",re.I
    )
    for path in prior:
        assert not matcher.search(path.read_text()),path
    return {"image_sha256":SHA,"index_rows":58144,"shard":"9R",
            "functions":{hex(entry):size for entry,size in ROWS.items()},
            "direct_callers":{hex(entry):[[hex(site),hex(owner)] for site,owner in sites]
                              for entry,sites in INCOMING.items()},
            "canonical_tag":"T4.5","prior_proposals_checked":len(prior)}


if __name__=="__main__":
    image,index,*prior=map(Path,sys.argv[1:])
    print(json.dumps(verify(image.read_bytes(),index,prior),indent=2))
```
