# E2741 - libmpr.so and libObj.so: dynamic-link provider of every imported symbol

Date: 2026-11-29. Offline static analysis of the packaged ILCE-6400 2.00 updater. No camera, USB, emulator or network.

## Question

The new `docs/libmpr-map/` and `docs/libobj-map/` shards list every undefined dynamic symbol (`imports`, 20% of each library's score). In libObj.so, 365 imports were already LOCATED: exactly the imports whose symbol libmpr.so defines (365 of the 370 such imports; the other five are listed below). This record applies the same rule to every import of both libraries: an import is LOCATED when the library that provides it at dynamic-link time is identified.

## Inputs

| Input | Size | SHA-256 |
| --- | ---: | --- |
| `nflasha15_unpacked/lib/libmpr.so` | 12,740,352 | `40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12` |
| `nflasha15_unpacked/lib/libObj.so` | 20,860,436 | `60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1` |
| Library search set | `nflasha15_unpacked/lib` and `nflasha7_unpacked/lib` of the same updater tree | every ELF32 LE file, indexed by `DT_SONAME` |

The extracted trees keep versioned file names (`libc-2.11.2.so`, `libstdc++.so.6.0.14`) and no soname links, so libraries are indexed by their own `DT_SONAME`, falling back to the file name. The initrd libraries (`nflasha3`) belong to another environment and are not used.

## Method

For each library: read `.dynsym` and `.dynamic` with `struct` (no third-party parser); take every `SHN_UNDEF` symbol with GLOBAL or WEAK binding; walk the `DT_NEEDED` graph breadth-first from the library, which is the order the glibc 2.11 dynamic linker searches a library loaded with its own dependencies; assign each import to the first library in that order that defines it (non-`SHN_UNDEF`, GLOBAL or WEAK, type NOTYPE/OBJECT/FUNC/TLS/IFUNC). Imports with no provider in that closure stay UNMAPPED. No import that is not UNMAPPED is changed (libmpr's three DECOMPILED imports from E0795 are kept).

The script below is the whole method. Its JSON output is committed as `docs/libmpr-map/import-providers.json` and `docs/libobj-map/import-providers.json` (symbol names and library names only).

```sh
python -I - libObj.so "$TREE/nflasha15_unpacked/lib" "$TREE/nflasha7_unpacked/lib" <<'PYTHON'
import json, os, struct, sys

def parse(path):
    d = open(path, "rb").read()
    assert d[:4] == b"\x7fELF" and d[4] == 1 and d[5] == 1, path
    shoff, = struct.unpack_from("<I", d, 0x20)
    shentsize, shnum, shstrndx = struct.unpack_from("<HHH", d, 0x2E)
    secs = [struct.unpack_from("<IIIIIIIIII", d, shoff + i * shentsize) for i in range(shnum)]
    def sec_bytes(s): return d[s[4]:s[4] + s[5]]
    dynsym = next(s for s in secs if s[1] == 11)
    strtab = sec_bytes(secs[dynsym[6]])
    name = lambda o: strtab[o:strtab.index(b"\0", o)].decode()
    defined, undefined = set(), set()
    sym = sec_bytes(dynsym)
    for i in range(1, len(sym) // 16):
        st_name, st_value, st_size, st_info, st_other, st_shndx = struct.unpack_from("<IIIBBH", sym, i * 16)
        n = name(st_name); bind = st_info >> 4; typ = st_info & 15
        if not n: continue
        if st_shndx == 0:
            if bind in (1, 2): undefined.add((n, bind))
        elif bind in (1, 2) and typ in (0, 1, 2, 6, 10):
            defined.add(n)
    needed = []; soname = None
    dyn = next((s for s in secs if s[1] == 6), None)
    if dyn:
        db = sec_bytes(dyn); ds = sec_bytes(secs[dyn[6]])
        for i in range(len(db) // 8):
            tag, val = struct.unpack_from("<iI", db, i * 8)
            if tag == 0: break
            if tag == 1: needed.append(ds[val:ds.index(b"\0", val)].decode())
            if tag == 14: soname = ds[val:ds.index(b"\0", val)].decode()
    return defined, undefined, needed, soname

lib, libdirs = sys.argv[1], sys.argv[2:]
index = {}
for dpath in libdirs:
    for f in sorted(os.listdir(dpath)):
        p = os.path.join(dpath, f)
        if not os.path.isfile(p) or os.path.islink(p): continue
        with open(p, "rb") as fh:
            if fh.read(6) != b"\x7fELF\x01\x01": continue
        try: info = parse(p)
        except Exception: continue
        for key in (info[3], f):
            if key and key not in index: index[key] = (p, info)
get = lambda n: index[n][1] if n in index else None
und = get(lib)[1]
order, seen, queue = [], {lib}, list(get(lib)[2])
while queue:
    n = queue.pop(0)
    if n in seen: continue
    seen.add(n); order.append(n)
    info = get(n)
    if info: queue += [m for m in info[2] if m not in seen]
res = {s: next((n for n in order if get(n) and s in get(n)[0]), None) for s, bind in sorted(und)}
print(json.dumps({"library": lib, "search_order": order, "providers": res}, indent=1, sort_keys=True))
PYTHON
```

Two runs per library gave identical output. Committed ledgers: `docs/libmpr-map/import-providers.json` SHA-256 `518f59894e5338133694f3b39d96db91e3e1bc284a8c7e8bdd5a3fff95ee3064`, `docs/libobj-map/import-providers.json` SHA-256 `f72d5ca3f4304538b13528822aaceed1518613c62ffdda47f5dceede990418f0`. Every library in both search orders was found in the search set.

## Results

| Library | Imports | Provider found | Newly LOCATED | Already LOCATED / DECOMPILED | Still UNMAPPED |
| --- | ---: | ---: | ---: | ---: | ---: |
| libmpr.so | 586 | 279 | 279 | 3 DECOMPILED (E0795) | 304 |
| libObj.so | 1,919 | 1,911 | 1,546 | 365 LOCATED | 8 |

libmpr.so providers: libc.so.6 84, libstdc++.so.6 60, libInfraFsys.so 54, libclema.so 34, libpthread.so.0 29, libgcc_s.so.1 11, libbackup.so 5, libm.so.6 2.

libObj.so providers: libmpr.so 370, libMWF.so 323, libBizFw.so 236, libBizFw2.so 197, libc.so.6 159, dataflowInfraFramework.so 138, libmprctrl.so 93, libstdc++.so.6 93, libInfraMediaCommon.so 37, libUsbControl.so 35, libNetContUtil.so 27, libm.so.6 27, libNetRemote.so 25, libGOConnectionManager.so 25, libpthread.so.0 24, libInfraFsys.so 23, libbackup.so 16, libNetCommon.so 15, libosal_uipc.so 15, libcompassutil.so 6, libosal_utm.so 6, libsencore.so 5, libdl.so.2 4, libutil_date.so 3, libpwinfo.so 2, libSysDef.so 2, libgcc_s.so.1 2, libtestcmd.so 2, librt.so.1 1.

Five libObj imports provided by libmpr.so were UNMAPPED while the other 365 were LOCATED; the rule applies to them the same way and they are now LOCATED: `MprFileIf::WriteAndFlush`, `MprFileIf::Open`, `MprFileIf::Stat`, `MprFileIf::Close`, `MprFileIf::Remove` (shard O2B). If they were left out on purpose, they can be reverted without affecting the rest.

## Still UNMAPPED

- libmpr.so, 304: no library in its `DT_NEEDED` closure defines them. 289 are defined by no library in the search set (Sony classes such as `HeaderSearchIf`, `DvdReaderFilter`), so they are expected from the executable or libraries that load libmpr.so; 18 are defined by exactly one library outside the closure (libosal_uipc.so 9, libosal_utm.so 5, libmprctrl.so 3, libutil_date.so 1). They would bind only if the hosting process has those libraries in its global scope, which is not established here.
- libObj.so, 8: `_Jv_RegisterClasses`, `__gmon_start__` (weak hooks), `InfraRemoteUsb::InfraRemoteUsb()`, `InfraRemoteUsb::~InfraRemoteUsb()`, `InfraCameraProfile::ReleaseInstance()`, `arch_phys_to_cache`, `kikilog_clear_notify_cb`, `kikilog_set_notify_cb`.

## Not established

- The process that loads each library and its global symbol scope; symbol versioning (`.gnu.version`) was not applied, so a provider is identified by name.
- What the imported functions do; this record only identifies where they are defined.
- The camera build (the live `libmpr.so` differs from the updater build, E0795).
