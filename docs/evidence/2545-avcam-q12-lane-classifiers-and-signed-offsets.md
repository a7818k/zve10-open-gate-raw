# E2545 — Q12 lane classes and signed offsets in the original record producer

Three fixed Shard 9R keys advance from DECOMPILED to SPEC_READY for the caller-admitted signed Q12 halfword domain. Two return lane-class bytes and one returns a signed halfword offset. All three execute in the same original record-producing caller through six distinct BL sites. The proposed vector is `(0 unmapped, 0 located, -3 decompiled, +3 spec_ready)`.

| Fixed key and native entry | Bytes / instructions | Prior owner | Original BL sites |
| --- | ---: | --- | --- |
| `0x63a45994` | 112 / 46 | `linked-decompiled-functions-1.jsonl:1151` | `0x63d75a84`, `0x63d75a90` |
| `0x63a45a08` | 124 / 52 | `linked-decompiled-functions-2.jsonl:1087` | `0x63d75a9e`, `0x63d75aaa` |
| `0x63d75988` | 106 / 46 | `linked-v3-decompiled-functions-2.jsonl:1307` | `0x63d75aba`, `0x63d75aca` |

Both `3f861ca7dd9e269a45c7a616f0c1197beb9af318` and `e2424fee16482bb2128d341f4fc75851fa96707f` have the same three exclusive DECOMPILED owners and zero matching tracked manual references. The published verifier checks the upstream Git tree, the indexed sizes (116, 128 and 108 bytes), the index logical identity, the body hashes and the decoded stock BL targets. The two classifier sizes exclude their four-byte literals `0x80000001`, each used in the parity path. The offset instruction span ends before the next routine. Adjacent `0x63d75944`, adjacent helper key `0x63d759f4` (native `0x63d759f2`) and parent key `0x63d75a24` (native `0x63d75a22`) are already SPEC_READY on both revisions and get zero credit.

## Numerical contracts

For both lane classifiers, the parent supplies a sign-extended 16-bit sample and a selector in 2 through 4. Every negative sample exits before the quotient calculation. Nonnegative samples use the integer bucket `floor(sample/4096)`, from 0 through 7.

| Input | Class A, `0x63a45994` | Class B, `0x63a45a08` |
| --- | --- | --- |
| Negative sample | 0 for selector 3, 1 otherwise | 3 for selector 4, 1 otherwise |
| Bucket zero | 2 for selector 3, 0 otherwise | 2 for selector 4, 0 otherwise |
| Selector 2, positive bucket | Parity | Parity |
| Selector 3, positive bucket | 2 minus remainder modulo 3 | 0 for a multiple of 3, otherwise 3 minus remainder |
| Selector 4, positive bucket | 0 for a multiple of 4, otherwise 4 minus remainder | 3 for bucket 3, otherwise the low byte of 2 minus remainder modulo 4 |

The offset body accepts an unsigned halfword base, a sign-extended halfword sample, a divisor in 1 through 4, and an unsigned byte mode. Mode 1 selects initial bias −3. The other modes select −5. On nonnegative samples, subtract the Q12 bucket from the bias, divide toward zero, and add to the base. On negative samples, divide only the bias toward zero, add to the base, and increase it by one for mode 1 and divisor 1 or 3, or mode 0 and divisor 1. The original owner returns the low halfword sign-extended to 32 bits.

The signed divider and remainder are stock code. Both classifiers reach the remainder helper at `0x635da034` only with a nonzero divisor. The offset reaches the signed quotient at `0x635d9da0` with divisors 1 through 4. The divided inputs here fit within the small signed scalar range. The zero-divisor continuation is outside the admitted caller domain.

The original parent derives divisor 1 through 4 from Q12 thresholds in an input halfword. Divisor 1 writes two zero classes directly. For higher divisors, mode 1 calls Class A, mode 0 calls Class B, and other modes preserve the prior class bytes. The parent supplies both offset computations regardless of mode, stores their low halfwords, publishes divisor minus one and computes the published count halfword using the already credited helper. The receipts distinguish the preserved byte and the two untouched trailing bytes from all stores. Fixtures begin at the original parent entry with a staged input record. The enclosing application owners and the semantic units of those fields remain unassigned.

The independent Python oracle expresses the signed quotient, remainder selection and record layouts mathematically. Each extract returned from 4,794 instrumented direct fixtures, their 4,794 hook-free controls, 220 original parent returns with observation and their 220 hook-free controls. The parent trace confirms the exact executed BL sites, register arguments and returned output bytes. Each extract also returned from 196,608 additional hook-free cases for each classifier (all 65,536 samples and all three selectors), and 786,432 hook-free offset cases (all samples and divisors with modes 0, 1 and a representative other mode, using a fixed base). The directed offset grid varies the base across both halfword signedness boundaries, the full-range wrap points and four representative modes. Tests are bounded to 1,300 instructions with only original arithmetic code and a synthetic ABI stack and record mapping.

The observed roots account for 132 of 144 starts. In each classifier, the original signed-halfword gate excludes the two predicated negative Q12 adjustment instructions and four starts from the negative parity-word adjustment. A sign-extended negative halfword has bit 15 set and returns before either block. A nonnegative halfword produces a bucket in 0 through 7, so masking with `0x80000001` can only produce 0 or 1. The offset reaches all 46 starts. The verifier requires these exact twelve exclusions and rejects any other local coverage gap.

## Reproduction

Set `IMAGE_A` and `IMAGE_B` to two separate extractions of the stock ILCE-6400 v2.00 image. Both have 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`, loaded at `0x635c6000`. Use Python with assertions enabled, Unicorn 2.1.4 and Capstone 5.0.7. Save the Python fences under their indicated names in a temporary directory named by `PACKET`, alongside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md). From the repository root, build the corrected index and run each verifier on both inputs. Its expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"
INDEX="$PACKET/index/avcam_map.sqlite"
for program in q12_lanes; do
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_A" "$INDEX" > "$PACKET/$program-a.json"
    PYTHONPATH=. python -B "$PACKET/$program.py" "$IMAGE_B" "$INDEX" > "$PACKET/$program-b.json"
    cmp "$PACKET/$program-a.json" "$PACKET/$program-b.json"
done
```

| Verifier | Matching receipt SHA-256 |
| --- | --- |
| `q12_lanes.py` | `e9a97dc153c56bcfa766b8209084475c4fb41c4f41f1bcfa590a23aec9532e63` |

## q12_lanes.py

```python
"""Verify stock packed Q12 classifiers, signed offset and their original caller."""
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
import struct
import subprocess
import sys

from capstone import Cs, CS_ARCH_ARM, CS_MODE_THUMB
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_READ, UC_PROT_EXEC, UC_PROT_WRITE, UC_HOOK_CODE
from unicorn.arm_const import UC_ARM_REG_CPSR, UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_SP, UC_ARM_REG_R0

from index_identity import IMAGE_SHA256, verify_index

BASE = 0x635c6000
A, B, OFFSET = 0x63a45994, 0x63a45a08, 0x63d75988
PARENT = 0x63d75a22
DIVISION = (0x635d9da0, 0x635da022)
DIVMOD = (0x635da034, 0x635da04e)
EXTRA = (0x63d759f2, PARENT)
STOP = 0x100000
STACK = 0x201000
DATA = 0x300000
MASK = 0xffffffff
BASELINE = "3f861ca7dd9e269a45c7a616f0c1197beb9af318"
BOUNDS = {A: 0x63a45a04, B: 0x63a45a84, OFFSET: 0x63d759f2}
EXCLUDED = {A: {0x63a459ae, 0x63a459b2, 0x63a459d4, 0x63a459d6, 0x63a459da, 0x63a459dc},
            B: {0x63a45a24, 0x63a45a28, 0x63a45a4a, 0x63a45a4c, 0x63a45a50, 0x63a45a52},
            OFFSET: set()}
MATURE = {0x63d75944, 0x63d759f4, 0x63d75a24}
SITES = {A: [0x63d75a84, 0x63d75a90], B: [0x63d75a9e, 0x63d75aaa], OFFSET: [0x63d75aba, 0x63d75aca]}

def word_signed(value, width):
    sign = 1 << (width-1)
    return (value + sign) % (2*sign) - sign

def signed_quotient(a,b):
    return abs(a)//b if a >= 0 else -(abs(a)//b)

def class_oracle(entry, sample, selector):
    if sample < 0:
        return (0 if selector == 3 else 1) if entry == A else (3 if selector == 4 else 1)
    bucket = sample//4096
    if bucket == 0:
        return 2 if selector == (3 if entry == A else 4) else 0
    remainder = bucket % selector
    if selector == 2:
        return remainder
    if entry == A:
        return (2-remainder) if selector == 3 else (4-remainder if remainder else 0)
    if selector == 3:
        return 3-remainder if remainder else 0
    if bucket == 3:
        return 3
    return (2-remainder) % 256

def offset_oracle(base, sample, divisor, mode):
    bias = -3 if mode == 1 else -5
    if sample >= 0:
        return word_signed(base + signed_quotient(bias - sample//4096, divisor), 16)
    bump = (mode == 1 and divisor in (1,3)) or (mode == 0 and divisor == 1)
    return word_signed(base + signed_quotient(bias, divisor) + bump, 16)

def git_find(revision, pattern, include):
    result = subprocess.run(["git","grep","-i","-n","-E",pattern,revision,"--",*include], capture_output=True, text=True)
    if result.returncode not in (0,1):
        raise RuntimeError(result.stderr)
    return result.stdout.splitlines()

def owners():
    pattern = "|".join(f"{key:08x}" for key in BOUNDS)
    revision = BASELINE
    if git_find(revision,pattern,["docs",":(exclude)docs/avcam-map/*.jsonl"]):
        raise RuntimeError("Potential manual grade hit")
    rows = {}
    for record in git_find(revision,pattern,["docs/avcam-map/*.jsonl"]):
        _, file, line, raw = record.split(":",3)
        row = json.loads(raw)
        va = row.get("va")
        if va not in {hex(key) for key in BOUNDS}:
            continue
        if va in rows or row.get("state") != "DECOMPILED" or row["shard"] != "9R":
            raise RuntimeError(f"Conflicting grade for {va} at {revision}")
        rows[va] = {"file": file, "line": int(line), "row": row}
    if len(rows) != len(BOUNDS):
        raise RuntimeError(f"Missing ownership at {revision}")
    mature = set()
    mature_pattern = "|".join(f"{key:08x}" for key in MATURE)
    for record in git_find(revision,mature_pattern,["docs/avcam-map/*.jsonl"]):
        _, file, line, raw = record.split(":",3)
        row = json.loads(raw)
        if row.get("state") == "SPEC_READY" and row.get("va") in {hex(key) for key in MATURE}:
            mature.add(int(row["va"],16))
    if mature != MATURE:
        raise RuntimeError(f"Mature exclusion set disagrees at {revision}: {mature}")
    return rows

def machine(image):
    uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
    for page in {va & -4096 for va in (A, B, OFFSET, PARENT, DIVISION[0], DIVMOD[0])}:
        uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(page, image[page-BASE:page-BASE+4096])
    for page in (STACK-4096, DATA):
        uc.mem_map(page, 4096, UC_PROT_READ | UC_PROT_WRITE)
    uc.mem_map(STOP, 4096, UC_PROT_READ | UC_PROT_EXEC)
    return uc

def start(cpu, entry, args):
    cpu.reg_write(UC_ARM_REG_CPSR,0x30)
    cpu.reg_write(UC_ARM_REG_SP,STACK)
    cpu.reg_write(UC_ARM_REG_LR,STOP|1)
    for i, value in enumerate(args):
        cpu.reg_write(UC_ARM_REG_R0+i,value&MASK)
    cpu.emu_start(entry|1,STOP,count=1300)
    if cpu.reg_read(UC_ARM_REG_PC) != STOP or cpu.reg_read(UC_ARM_REG_SP) != STACK:
        raise RuntimeError(f"Boundary {entry:#x} {args} stopped at {cpu.reg_read(UC_ARM_REG_PC):#x}")
    return cpu.reg_read(UC_ARM_REG_R0)

def run_direct(image, entry, fixtures, traced):
    cpu = machine(image)
    visited = set()
    routes = Counter()
    path = []
    if traced:
        def observe(uc, pc, size, data):
            if entry <= pc < BOUNDS[entry]:
                visited.add(pc)
                path.append(pc-entry)
            elif not any(lo <= pc < hi for lo,hi in (DIVISION,DIVMOD)):
                raise RuntimeError(f"Escaped numerical arithmetic at {pc:#x}")
        cpu.hook_add(UC_HOOK_CODE,observe)
    digest = sha256()
    for args in fixtures:
        path.clear()
        expected = class_oracle(entry,*args) if entry in (A,B) else offset_oracle(*args)
        actual = start(cpu,entry,args)
        if expected & MASK != actual:
            raise RuntimeError(f"{entry:#x} {args}: expected {expected & MASK:#x}, observed {actual:#x}")
        if traced:
            routes[tuple(path)] += 1
        digest.update(struct.pack("<I",actual))
    return {"count":len(fixtures),"digest":digest.hexdigest(),"visited":[hex(pc) for pc in sorted(visited)],
            "paths":[[list(path),count] for path,count in sorted(routes.items())]}

def parent_expected(selector_code, a,b, base_a,base_b, mode,count):
    d = (selector_code-1)//4096 + 1 if 0 < selector_code <=0x4000 else 1
    family = A if mode == 1 else B
    selectors = (0,0) if d == 1 else (class_oracle(family,a,d),class_oracle(family,b,d)) if mode in (0,1) else (0xcd,0xcd)
    first, second = [offset_oracle(base,sample,d,mode)&0xffff for base,sample in ((base_a,a),(base_b,b))]
    expected = struct.pack("<BBHHBBH",*selectors,first,second,d-1,0xcd,0 if d==1 else (count+d-1)//d)
    calls = {}
    if d>1 and mode in (0,1):
        calls[family] = [(a,d),(b,d)]
    calls[OFFSET] = [(base_a,a,d,mode),(base_b,b,d,mode)]
    return expected,calls

def run_parent(image,traced):
    cpu = machine(image)
    observed = {}
    observed_sites = []
    if traced:
        def observe(uc,pc,size,data):
            if pc in {site for sites in SITES.values() for site in sites}:
                observed_sites.append(pc)
            if pc in BOUNDS:
                width=4 if pc==OFFSET else 2
                values=tuple(cpu.reg_read(UC_ARM_REG_R0+i) for i in range(width))
                values=(values[0],word_signed(values[1],32),*values[2:]) if pc==OFFSET else (word_signed(values[0],32),values[1])
                observed.setdefault(pc,[]).append(values)
            if not any(lo<=pc<hi for lo,hi in (*BOUNDS.items(),EXTRA,(PARENT,0x63d75ae4),DIVISION,DIVMOD)):
                raise RuntimeError(f"Escaped Q12 caller at {pc:#x}")
        cpu.hook_add(UC_HOOK_CODE,observe)
    digest = sha256()
    n = 0
    for selector in (0,1,0x1000,0x1001,0x2000,0x2001,0x3000,0x3001,0x4000,0x4001,0xffff):
        for mode in (0,1,2,255):
            for a,b,base_a,base_b,count in ((-32768,32767,0,65535,65535),(-1,0,1,32768,1),(4095,4096,2,32767,7),(12288,28672,65535,5,8),(16384,24576,123,456,0)):
                observed.clear()
                observed_sites.clear()
                record = struct.pack("<HhhHHBxH",selector,a,b,base_a,base_b,mode,count)
                cpu.mem_write(DATA,record)
                cpu.mem_write(DATA+0x100,b"\xcd"*12)
                start(cpu,PARENT,(DATA,DATA+0x100,0x11111111,0x22222222))
                expected, calls = parent_expected(selector,a,b,base_a,base_b,mode,count)
                actual = bytes(cpu.mem_read(DATA+0x100,12))
                if actual != expected+b"\xcd\xcd" or bytes(cpu.mem_read(DATA,len(record))) != record:
                    raise RuntimeError(f"Parent record mismatch at {selector:#x}, {mode}, {a}, {b}: {actual.hex()} vs {expected.hex()}")
                expected_sites = [site for key in calls for site in SITES[key]]
                if traced and (observed != calls or observed_sites != expected_sites):
                    raise RuntimeError(f"Parent call arguments mismatch {observed}")
                digest.update(actual)
                n+=1
    return {"count":n,"digest":digest.hexdigest()}

def main():
    image = Path(sys.argv[1]).read_bytes()
    if sha256(image).hexdigest() != IMAGE_SHA256:
        raise ValueError("Unexpected stock image digest")
    fixed = owners()
    index = verify_index(sys.argv[2])
    db = sqlite3.connect(Path(sys.argv[2]).resolve().as_uri()+"?mode=ro",uri=True)
    md = Cs(CS_ARCH_ARM,CS_MODE_THUMB)
    comprehensive = {}
    axis = sorted({-32768,32767,*[i*4096+delta for i in range(-7,8) for delta in (-1,0,1)]})
    for entry, end in BOUNDS.items():
        row = fixed[hex(entry)]["row"]
        size,region = db.execute("select size,region from function where va=?",(entry,)).fetchone()
        if size!=row["index_size"] or region!="code":
            raise RuntimeError("Fixed index span disagrees")
        data = image[entry-BASE:end-BASE]
        inst = list(md.disasm(data,entry))
        if sha256(data).hexdigest()!=row["body_sha256"] or len(inst)!=row["body_insns"]:
            raise RuntimeError("Callable body digest disagrees")
        for site in SITES[entry]:
            links = db.execute("select kind,caller_va from call_edge where site_va=? and callee_va=?",(site,entry)).fetchall()
            original = next(md.disasm(image[site-BASE:site-BASE+4],site))
            if links != [("bl",0x63d75a24)] or original.mnemonic != "bl" or int(original.op_str[1:],16)!=entry:
                raise RuntimeError("Caller witness does not match")
        fixtures = [(sample,selector) for sample in axis for selector in (2,3,4)] if entry != OFFSET else [(base,sample,d,mode) for base in (0,1,32767,32768,65534,65535) for sample in axis for d in (1,2,3,4) for mode in (0,1,2,255)]
        traced = run_direct(image,entry,fixtures,True)
        control = run_direct(image,entry,fixtures,False)
        if traced["digest"] != control["digest"]:
            raise RuntimeError("Tracer affects result")
        reached = {int(pc,16) for pc in traced["visited"]}
        missing = {item.address for item in inst if item.address not in reached}
        if missing != EXCLUDED[entry]:
            raise RuntimeError(f"Unaccounted local coverage gap: {entry:#x} {missing}")
        missing = [hex(address) for address in sorted(missing)]
        more = [(sample,selector) for sample in range(-32768,32768) for selector in (2,3,4)] if entry!=OFFSET else [(0x8001,sample,d,mode) for sample in range(-32768,32768) for d in (1,2,3,4) for mode in (0,1,2)]
        exhaustive = run_direct(image,entry,more,False)
        comprehensive[hex(entry)] = {**fixed[hex(entry)],"caller_BLs":[hex(site) for site in SITES[entry]],
                                       "traced":traced,"hook_free":control,"additional_exhaustive_hook_free":exhaustive,"unvisited":missing}
    parent_trace = run_parent(image,True)
    parent_control = run_parent(image,False)
    if parent_trace != parent_control:
        raise RuntimeError("Parent result changed with tracer")
    print(json.dumps({"index":index,"image":IMAGE_SHA256,"verified_baseline":BASELINE,
                      "mature_exclusions":[hex(key) for key in sorted(MATURE)], "verified":comprehensive,"parent":{"traced":parent_trace,"hook_free":parent_control}},indent=2))

if __name__=="__main__":
    main()
```
