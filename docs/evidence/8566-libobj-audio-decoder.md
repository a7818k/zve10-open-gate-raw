# E8566 — Audio playback requests and speed ratios

The stock player stores playback speed as two separate unsigned bytes, numerator first. In the 3/2 fixture the caller wrote 3 and 2 to adjacent bytes. A separate replay of the dispatch tail passed the address of that pair to the audio bridge. The stop and close requests each write one zero byte, at different offsets. Open and start use larger records with a mixture of word and halfword fields.

Five O2B imports advance from LOCATED to DECOMPILED for their caller-side contracts. The original code shows how the player builds the requests and handles a provider status. The actual decoder in libmpr.so, units applied by the provider, and resulting audio output remain open. [Per-request fields and call sites](../libobj-map/O2B-audio-decoder.jsonl)

## What the player passes

All five bridges take the receiver in r0 and the request pointer in r1. The dispatcher loads the bridge from its own +0x36f0. It passes pointers to the following embedded records. The offsets are relative to the dispatcher.

| Request | Buffer | Observed layout | Tail branch to bridge | Provider call |
| --- | ---: | --- | --- | --- |
| Open | +0x364c | Eight typed values at relative offsets 0, 4, 8, 12, 16, 20, 24 and 28. The fields at 12 and 20 are halfwords. The other six are words. | 0x9596fe to 0x97cbb8 | 0x97cbd2 |
| Start | +0x366c | One word at 0 and two halfwords at 4 and 6. | 0x95984a to 0x97cc04 | 0x97cc1e |
| Stop | +0x3674 | Writes one zero byte at 0x9598c2. | 0x9598cc to 0x97cc50 | 0x97cc6a |
| Close | +0x3675 | Writes one zero byte at 0x9598f2. | 0x9598fc to 0x97cc9c | 0x97ccb6 |
| Change speed | +0x3676 | Numerator at 0, denominator at 1. Stores at 0x959940 and 0x959986. | 0x95999a to 0x97cce8 | 0x97cd02 |

For all 13 typed fields, the verifier checked the original GetParam arguments, the caller's nonnull branch to the matching unsigned GetValue import, and the destination and width of the store in a separate continuation. Three distinct values per field produced exactly 39 expected writes. Four ratio fixtures (1/2, 1/1, 3/2 and 2/1) preserved both bytes. The two monitor calls received the same individual values. Their format digests in the receipt identify the numerator and denominator observations. These fields describe requests prepared in memory. Provider reads, timing and playback speed were not measured.

The five distinct Thumb entries lie within one SQLite unwind interval, 0x0097cbb8–0x0097cd80. Each is a direct tail-branch target from an independently checked player call site. The bridge saves the incoming request pointer, reads its monitor at +0x20, and calls the helper at 0x976990. All five runs from the original entries stopped at ConPutMessageHeader, PLT 0x1039ac, with that monitor as r0. From the continuation immediately before the provider call, r0 was the word at bridge+0 and r1 was the original request pointer. This fragment made no writes.

## Provider status

The verifier ran the continuation after each provider call with four separately supplied statuses. Zero reached the original caller return with r0 equal to zero. Values 1, 0x101 and 0xffffffff reached the local status helper at 0x9453c0. In those fifteen runs r1 preserved the entire status, r0 held the operation below and the stack contained its diagnostic identifier.

| Request | Operation in r0 | Diagnostic identifier at sp |
| --- | ---: | ---: |
| Open | 0x100 | 0x11de |
| Start | 0x101 | 0x11fb |
| Stop | 0x102 | 0x1218 |
| Close | 0x103 | 0x1235 |
| Change speed | 0x10f | 0x1252 |

Each provider call was an ARM PLT entry matched to its jump slot and the prior libmpr.so attribution. The continuations establish the handling of a supplied status. The verifier never returns a synthetic value from the monitor, parameter reader or decoder. The five successful continuation returns provide no SPEC_READY credit for an external implementation.

## Reproduction

Measured on 2026-12-02 at upstream commit `2ed054042736695f1dce2ded0bd6491611523475` with CPython 3.15.2, pyelftools 0.33, Capstone 5.0.7, Unicorn 2.1.4 and SQLite 3.54.1. The updater and ELF matched their hashes. The fresh index reported 1,919 imports and left the tracked map clean. [Prior provider inventory](2741-libmpr-libobj-import-providers.md) · [Slot attribution](8518-libobj-o1a-plt-slot-providers.md)

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/audio-decoder.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -c 'import json; print("\n".join(json.loads(s)["symbol"] for s in open("docs/libobj-map/O2B-audio-decoder.jsonl")))' > "$OUT/symbols"
while read -r sym; do python -m tools.research.knowledge_map query "$sym"; done < "$OUT/symbols"
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8566-libobj-audio-decoder.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O2B-audio-decoder.jsonl
```

All five rows reproduced. Independent fragments use the same SHA-checked ELF with guest writes disabled on its image and an initial CPU context restored before each run. A linear decode from the beginning of the unwind row stopped in a literal pool before the start handler. Decoding the verified Thumb tail and the start handler's instructions at their aligned entries resolved the bounds. All observed field values and pointers are fixtures. The monitor methods and external provider calls remain the execution boundaries.

```python
import hashlib
import json
import os
import sqlite3
from pathlib import Path

from tools.research.libobj_abi_replay import Emu, Image, REGS, RET_TRAP, STACK
from unicorn import UC_PROT_EXEC, UC_PROT_READ
from unicorn.arm_const import UC_ARM_REG_PC, UC_ARM_REG_SP

image = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
providers = {r["sym"]: r for line in Path("docs/libobj-map/plt-slot-providers.jsonl").read_text().splitlines()
             if (r := json.loads(line)).get("sym", "").startswith("_ZN5MprIf")}
emu = Emu(image)
emu.uc.mem_protect(0, image.mapped()[0], UC_PROT_READ | UC_PROT_EXEC)
pristine = emu.uc.context_save()
owner = emu.alloc(0x3800, "audio dispatcher")
bridge = emu.alloc(0x40, "audio bridge")
monitor = emu.alloc(64, "monitor")
provider = emu.alloc(64, "provider")
message = emu.alloc(64, "message")
param = emu.alloc(16, "typed parameter")
emu.w32(owner+0x36f0, bridge)
emu.w32(bridge, provider)
emu.w32(bridge+0x20, monitor)
frame = STACK + 0x20000
sp = frame - 8

def insn(pc):
    return next(image.md.disasm(image.read(pc, 4), pc))

def target(pc):
    op = insn(pc)
    assert op.mnemonic in ("b.w", "bl", "blx") and op.op_str.startswith("#0x")
    return int(op.op_str[1:], 16)

def fragment(start, end, registers):
    emu.uc.context_restore(pristine)
    for reg, value in registers.items():
        emu.uc.reg_write(REGS[reg], value)
    emu.uc.reg_write(UC_ARM_REG_SP, sp)
    emu.count = 0
    emu.stop = None
    emu.trace.clear()
    emu.writes.clear()
    emu.stops[end] = "endpoint"
    try:
        emu.uc.emu_start(start | 1, 0, count=120)
        pc = emu.uc.reg_read(UC_ARM_REG_PC)
        assert pc == end and emu.count < 120, (hex(start), hex(end), hex(pc), emu.stop)
        return emu._regs()
    finally:
        del emu.stops[end]

# For each typed value: prepare its key, call GetParam, call GetValue, store to the request.
fields = [
    (0x95954c,0x959554,0x95955a,0x95956c,4,0x4c),
    (0x959562,0x959570,0x95959a,0x9595a4,4,0x50),
    (0x95959e,0x9595a8,0x9595d2,0x9595dc,4,0x54),
    (0x9595d6,0x9595e0,0x95960a,0x959614,2,0x58),
    (0x95960e,0x95961a,0x959644,0x95964e,4,0x5c),
    (0x959648,0x959652,0x95967c,0x959686,2,0x60),
    (0x959680,0x95968c,0x9596b6,0x9596c0,4,0x64),
    (0x9596ba,0x9596c4,0x9596ee,0x9596f4,4,0x68),
    (0x9597b0,0x9597b8,0x9597be,0x9597d0,4,0x6c),
    (0x9597c6,0x9597d4,0x9597fe,0x959808,2,0x70),
    (0x959802,0x95980e,0x959838,0x95983e,2,0x72),
    (0x959920,0x959928,0x95992e,0x959940,1,0x76),
    (0x95994a,0x959952,0x95997c,0x959986,1,0x77),
]
field_receipts = []
for number, (start, query, getter, store, width, offset) in enumerate(fields):
    tag = {4:8, 2:6, 1:4}[width]
    regs = {0:0,4:owner+0x3680,5:owner+0x3600,6:message,7:frame}
    assert target(query) == 0x1000f0 and "ObjMsg8GetParam" in image.plt[target(query)]["name"]
    assert fragment(start, target(query), regs)[:3] == [message, 0x7000+number, tag]
    value_target = target(getter)
    assert f"TypeE{tag}EE8GetValue" in image.plt[value_target]["name"]
    assert fragment(query+4, value_target, {**regs,0:param})[0] == param
    for byte in (0x01,0x4b,0x85):
        value = int.from_bytes(bytes([byte]) * width, "little")
        emu.uc.mem_write(owner+0x364c, bytes([0xa5])*44)
        storage = owner if number in (0,8,11) else owner+0x3600
        fragment(getter+4, store+insn(store).size, {**regs,0:value,5:storage})
        dest = owner+0x3600+offset
        assert emu.writes == [(store, dest, width, value)]
        assert int.from_bytes(emu.uc.mem_read(dest, width), "little") == value
    field_receipts.append(dict(key=hex(0x7000+number),type=tag,width=width,
                               get_param=hex(query),get_value=hex(getter),store=hex(store),
                               object_offset=hex(0x3600+offset)))

# The speed control preserves a numerator and denominator as separate bytes.
for numerator, denominator in ((1, 2), (1, 1), (3, 2), (2, 1)):
    emu.uc.mem_write(owner+0x3676, b"\xa5\xa5")
    for value, pc, reg5, name, item in (
        (numerator,0x959932,owner,"numerator",field_receipts[11]),
        (denominator,0x959980,owner+0x3600,"denominator",field_receipts[12]),
    ):
        result = fragment(pc,0x1030f8,{0:value,4:owner+0x3680,5:reg5})
        description = image.cstr(result[1])
        assert name in description.lower() and result[2] == value
        item["role"] = name
        item["monitor_format_sha256"] = hashlib.sha256(description.encode("latin1")).hexdigest()
    assert bytes(emu.uc.mem_read(owner+0x3676,2)) == bytes((numerator,denominator))

# The request caller tail-branches to a distinct bridge entry for each operation.
operations = [
    ("Open",0x9596f2,0x9596fe,0x97cbb8,0x97cbd2,0x100,0x11de,0x4c,field_receipts[:8]),
    ("Start",0x95983c,0x95984a,0x97cc04,0x97cc1e,0x101,0x11fb,0x6c,field_receipts[8:11]),
    ("Stop",0x9598ba,0x9598cc,0x97cc50,0x97cc6a,0x102,0x1218,0x74,[]),
    ("Close",0x9598ea,0x9598fc,0x97cc9c,0x97ccb6,0x103,0x1235,0x75,[]),
    ("ChangeSpeed",0x959990,0x95999a,0x97cce8,0x97cd02,0x10f,0x1252,0x76,field_receipts[11:]),
]
for action, start, tail, entry, site, operation, line_id, offset, typed_fields in operations:
    buffer = owner+0x3600+offset
    assert target(tail) == entry
    assert db.execute("select max(vaddr) from functions where vaddr<=?",(entry,)).fetchone() == (0x97cbb8,)
    assert db.execute("select min(vaddr) from functions where vaddr>?",(entry,)).fetchone() == (0x97cd80,)
    slot = image.plt[target(site)]
    symbol = slot["name"]
    assert "AudioDec"+action+"E" in symbol and providers[symbol]["prov"] == "libmpr.so"
    assert int(providers[symbol]["r_offset"],16) == slot["got"]
    assert db.execute("select domain from imports where symbol=?",(symbol,)).fetchone() == ("O2B",)
    emu.uc.mem_write(buffer,b"\xa5")
    regs = {0:1,4:owner+0x3680,5:owner if action in ("Stop","Close") else owner+0x3600,
            7:frame,8:buffer}
    assert fragment(start,entry,regs)[:2] == [bridge,buffer]
    if action in ("Stop","Close"):
        assert [(a,n,v) for _,a,n,v in emu.writes] == [(buffer,1,0)]
    emu.uc.context_restore(pristine)
    first = emu.call(entry,(bridge,buffer))
    assert first[:2] == ("plt",0x1039ac) and first[3][0] == monitor
    assert "ConPutMessageHeader" in first[2]
    assert fragment(site-4,target(site),{4:bridge,5:buffer})[:2] == [provider,buffer]
    assert not emu.writes
    # The status is an independent continuation input, never a provider reply.
    for value in (0,1,0x101,0xffffffff):
        emu.w32(frame+12,RET_TRAP | 1)
        result = fragment(site+4,0x9453c0 if value else RET_TRAP,{0:value,7:frame})
        if value:
            assert result[:2] == [operation,value] and emu.r32(sp) == line_id
        else:
            assert result[0] == 0 and not emu.writes
    print(json.dumps(dict(symbol=symbol,state="DECOMPILED",evidence=["E8566"],
                          tail=hex(tail),entry=hex(entry),call=hex(site),plt=hex(target(site)),
                          got=hex(slot["got"]),buffer=hex(buffer-owner),status_operation=hex(operation),
                          diagnostic_id=hex(line_id),fields=typed_fields),separators=(",",":")))
```
