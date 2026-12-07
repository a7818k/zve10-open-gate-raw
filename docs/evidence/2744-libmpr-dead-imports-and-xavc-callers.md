# E2744 - libmpr.so: six dead imports, and the callers of the three XavcMultiplexFilter imports

Date: 2026-11-29. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network.

## Question

E2741 found that 304 of libmpr.so's 586 imports have no provider in its own `DT_NEEDED` closure, and 289 of them are defined by no ELF file in the `nflasha15`, `nflasha7` and `nflasha3` trees. [E0795](0795-a6400-libmpr-libobj-opengate-swarm.md) section 3.2 graded three such imports (the `XavcMultiplexFilter` functions) DECOMPILED as dead imports: no provider in any tree, the name present only in libmpr.so, and "0 direct callers" of their PLT stubs. This record applies the same three conditions to all 289 orphan imports, with a caller scan that also covers Thumb `BL`/`BLX`.

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| Trees scanned | `nflasha15_unpacked`, `nflasha7_unpacked`, `nflasha3_unpacked` of the same updater | every regular file |

libmpr.so is Thumb-2 code: all 3,020 exported FUNC symbols have bit 0 of `st_value` set (some disassembler front ends hide that bit), so its calls into the ARM-mode PLT are Thumb `BLX` instructions.

## Method

The script below (capstone for the PLT, `struct` for the rest):

1. Collects the names defined (non-`SHN_UNDEF`, GLOBAL or WEAK) by every ELF file in the three trees, and keeps libmpr's GLOBAL/WEAK undefined symbols that none of them defines (289 orphans).
2. Maps each `R_ARM_JUMP_SLOT` relocation (`.rel.plt`, type 22) to its GOT slot, and each 12-byte ARM PLT entry (`add ip, pc, #`; `add ip, ip, #`; `ldr pc, [ip, #]!`) to the GOT slot it loads: 571 slots, 571 stubs.
3. Counts direct callers of each stub in every executable section except `.plt`: ARM `B`/`BL`/`BLX` encodings at every word, and Thumb 32-bit `BL`/`BLX` encodings at every halfword, accepting the stub address or the 4 bytes before it (the Thumb entry veneer). The halfword scan can only add false callers, never hide a real one, so "zero callers" is conservative. As a control, `memcpy` has 2,472 callers, `pthread_mutex_lock` 74 and `malloc` 36; 551 of the 571 stubs have at least one caller.
4. Byte-scans every file of the three trees for the NUL-terminated name.

```sh
python -I - "$TREE/nflasha15_unpacked/lib/libmpr.so" "$TREE/nflasha15_unpacked" "$TREE/nflasha7_unpacked" "$TREE/nflasha3_unpacked" <<'PYTHON'
import json, os, struct, sys
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM

def sections(d):
    shoff, = struct.unpack_from("<I", d, 0x20); shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    S = [struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize) for i in range(shnum)]
    names = d[S[shstrndx][4]:S[shstrndx][4] + S[shstrndx][5]]
    nm = lambda o: names[o:names.index(b"\0", o)].decode()
    return {nm(s[0]): s for s in S}, S

def dynsyms(d, S):
    ds = next(s for s in S if s[1] == 11); st = d[S[ds[6]][4]:S[ds[6]][4] + S[ds[6]][5]]
    out = []
    for i in range(len(d[ds[4]:ds[4] + ds[5]]) // 16):
        n, v, sz, info, oth, shn = struct.unpack_from("<IIIBBH", d, ds[4] + i * 16)
        out.append((st[n:st.index(b"\0", n)].decode(), v, shn, info))
    return out

def defined_names(path):
    d = open(path, "rb").read()
    if d[:6] != b"\x7fELF\x01\x01": return set()
    try:
        sec, S = sections(d); return {n for n, v, shn, info in dynsyms(d, S) if shn != 0 and (info >> 4) in (1, 2) and n}
    except Exception: return set()

def main():
    lib, trees = sys.argv[1], sys.argv[2:]
    d = open(lib, "rb").read(); sec, S = sections(d); syms = dynsyms(d, S)
    files = []
    for t in trees:
        for dp, dn, fn in os.walk(t):
            for f in fn:
                p = os.path.join(dp, f)
                if os.path.isfile(p) and not os.path.islink(p): files.append(p)
    defined = set()
    for p in files: defined |= defined_names(p)
    und = {n for n, v, shn, info in syms if shn == 0 and n and (info >> 4) in (1, 2)}
    orphans = sorted(und - defined)
    # GOT slot per JUMP_SLOT relocation
    relplt = sec[".rel.plt"]; slot = {}
    for i in range(relplt[5] // 8):
        off, info = struct.unpack_from("<II", d, relplt[4] + i * 8)
        if info & 0xFF == 22: slot[syms[info >> 8][0]] = off
    # PLT stubs: decode .plt, compute GOT target of each 12-byte entry (add ip,pc,#; add ip,ip,#; ldr pc,[ip,#]!)
    plt = sec[".plt"]; md = Cs(CS_ARCH_ARM, CS_MODE_ARM); stub = {}
    insns = list(md.disasm(d[plt[4]:plt[4] + plt[5]], plt[3]))
    for k in range(len(insns) - 2):
        a, b, c = insns[k:k + 3]
        if a.mnemonic == "add" and a.op_str.startswith("ip, pc, #") and b.mnemonic == "add" and b.op_str.startswith("ip, ip, #") and c.mnemonic == "ldr" and c.op_str.startswith("pc, [ip, #"):
            got = a.address + 8 + int(a.op_str.split("#")[1], 0) + int(b.op_str.split("#")[1], 0) + int(c.op_str.split("#")[1].rstrip("]!"), 0)
            stub[got] = a.address
    # direct callers: ARM B/BL/BLX(imm) and Thumb BL/BLX over SHF_EXECINSTR sections other than .plt
    targets = {}
    for name, s in sec.items():
        if not (s[2] & 4) or name == ".plt": continue
        base, off, size = s[3], s[4], s[5]
        for i in range(0, size - 3, 4):
            w, = struct.unpack_from("<I", d, off + i)
            if (w >> 25) & 7 == 5:
                imm = w & 0xFFFFFF; imm = imm - (1 << 24) if imm & 0x800000 else imm
                tgt = base + i + 8 + (imm << 2) + ((2 if (w >> 28) == 0xF and (w >> 24) & 1 else 0))
                targets.setdefault(tgt, []).append(base + i)
    # Thumb BL / BLX (T1/T2 32-bit encodings) at every halfword: a brute-force scan can only add
    # false callers, never hide a real one, so "zero callers" stays a conservative claim.
    for name, s in sec.items():
        if not (s[2] & 4) or name == ".plt": continue
        base, off, size = s[3], s[4], s[5]
        for i in range(0, size - 3, 2):
            h1, h2 = struct.unpack_from("<HH", d, off + i)
            if (h1 & 0xF800) != 0xF000 or (h2 & 0xC000) != 0xC000: continue
            S_ = (h1 >> 10) & 1; J1 = (h2 >> 13) & 1; J2 = (h2 >> 11) & 1
            I1 = 1 - (J1 ^ S_); I2 = 1 - (J2 ^ S_)
            imm = (S_ << 24) | (I1 << 23) | (I2 << 22) | ((h1 & 0x3FF) << 12) | ((h2 & 0x7FF) << 1)
            if S_: imm -= 1 << 25
            pc = base + i + 4
            tgt = ((pc & ~3) + imm) if not (h2 & 0x1000) else (pc + imm)   # BLX: word-aligned PC
            targets.setdefault(tgt, []).append(base + i)
    res = {}
    for n in orphans:
        g = slot.get(n); st_ = stub.get(g) if g is not None else None
        callers = (targets.get(st_, []) + targets.get(st_ - 4, [])) if st_ is not None else []
        nb = (n + "\0").encode()
        hits = sorted({os.path.relpath(p, os.path.commonpath(trees)) for p in files if nb in open(p, "rb").read()})
        res[n] = {"got": hex(g) if g is not None else None, "plt_stub": hex(st_) if st_ is not None else None,
                  "direct_callers": [hex(x) for x in callers], "files_with_name": hits}
    print(json.dumps({"library": os.path.basename(lib), "orphans": len(orphans), "plt_stubs": len(stub), "jump_slots": len(slot), "symbols": res}, indent=1, sort_keys=True))

main()
PYTHON
```

Two runs gave identical output (SHA-256 `a73bd2dc21efbe0c90b4a9dafeb88c475fca47ae37022855496bd9498702c2ed`). A per-symbol summary (stub, number of direct callers, files containing the name) is committed as `docs/libmpr-map/orphan-imports.json`, SHA-256 `45c37b11cb8a69acea1d60d91267ef2d111bd1f864ac5a76d7fc3e589699cd04`.

## Results

Of the 289 orphan imports, 281 have at least one direct caller, so they are live imports that the loading process must provide; they stay UNMAPPED. Eight have no direct caller:

| Import | PLT stub | Name found in | Grade |
| --- | --- | --- | --- |
| `ff4_l_vuplay_del_iseg` | 0x192720 | libmpr.so only | DECOMPILED (dead import) |
| `ff4_l_vuplay_del_mseg` | 0x192570 | libmpr.so only | DECOMPILED (dead import) |
| `ff4_l_vurec_del_media_segment` | 0x193344 | libmpr.so only | DECOMPILED (dead import) |
| `ff4_l_vurec_del_segment` | 0x192e80 | libmpr.so only | DECOMPILED (dead import) |
| `mbpClearStreamArea` | 0x191d18 | libmpr.so only | DECOMPILED (dead import) |
| `mbpSetStreamArea` | 0x192bb0 | libmpr.so only | DECOMPILED (dead import) |
| `__gmon_start__` | 0x1920f8 | also in three `bin/*.elf` | unchanged (weak profiling hook) |
| `_Jv_RegisterClasses` | none | also in three `bin/*.elf` | unchanged (weak hook, no PLT slot) |

The six graded imports also have no `.rel.dyn` relocation (no data pointer to them): their only reference is their `R_ARM_JUMP_SLOT`.

## Note on E0795 section 3.2

The three `XavcMultiplexFilter` PLT stubs do have direct callers, all Thumb `BLX`: `0x59a350` (to `+0x1932B8`), `0x59a3c4` (to `+0x191FA0`) and `0x59a3d8` (to `+0x1924DC`). All three lie in one function, `0x59a33c..0x59a3f4` (its `.ARM.exidx` row), which is not exported. A scan of Thumb `BL`/`B.W`/`BLX` encodings, of 4-byte data words and of `R_ARM_RELATIVE` relocations finds no reference to `0x59a33c`/`0x59a33d`; PC-relative address computations were not scanned. So E0795's conclusion (the class contributes no behaviour) is consistent with this, but the reason is that the calling function itself has no reference found, not that the stubs have no caller. Their DECOMPILED state is not changed here.

## Not established

- Whether any of the 281 live orphan imports are provided by the executable or by libraries outside these three trees, and by which.
- PC-relative (`ADR`/`ADD Rd, PC`) computations of the address of function `0x59a33c`.
- What the six dead imports would have done; whether the camera build imports them (the captured `libmpr.so` differs, E0795).
