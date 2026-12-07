"""The WiFiSync resolver against real firmware files, with tools/fw_profiles as the oracle.

For each firmware set found, each library the mod needs (libmpr.so, libInfraFsys.so,
im.elf, libbackup.so) is laid out as glibc's dynamic linker maps it: its PT_LOAD segments
page by page at a load base, the gap between them unreadable, R_ARM_RELATIVE words and
lazy JUMP_SLOT words moved by the bias, and .dynamic either as in the file or with its
d_ptr values relocated (what glibc's elf_get_dynamic_info does on ARM). The /proc/self/maps
lines of that layout go through rs_maps_line(); the resolver, built for this computer
(mods/wifisync/test_resolver_host.c, run mode, AddressSanitizer and UBSan on), then
answers. Its answers must equal:

  * what tools/fw_profiles reports for the set (the profile.json it wrote in its cache,
    checked to be of these very files by SHA-256): ConPutWriteStill, the six Fsys entries,
    the GOT words of open and close, the /sys/power/state string, the open/close PLT stubs
    and the suspend function (the literal and the load must lie in it);
  * for a set that one of mods/wifisync/camera_profiles/*.json describes (by SHA-256 of
    libmpr.so): its sites, literal word and suspend-hook section;
  * pyelftools for what neither names (Backup_read_4Byte, the GOT word of write).

Firmware is data: it is parsed and copied, never run. Inputs: FW_PROFILES_CACHE (or the
cache tools/fw_profiles finds itself when it is importable), WIFISYNC_FIRMWARE_DIRS (flat
folders of the same files, matched to a cached set by SHA-256) and WIFISYNC_RESOLVER_EXTRA
(folders laid out <set>/usr/lib/libbackup.so). With none of them, everything is a skip.
Output and receipt: set names, offsets, sizes, hashes and reason names only.

    python -m tools.research.wifisync_resolver_check [--fuzz N] [--receipt FILE]
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
MOD = ROOT / "mods" / "wifisync"
OUT = ROOT / "artifacts" / "tests" / "wifisync-resolver"
SIGS_H = MOD / "wifisync_resolver_sigs.h"
CAMERA_PROFILES = MOD / "camera_profiles"

PAGE = 0x1000
# The 12 bytes the capture hook replaces (tools/wifisync_hook_profile.py CON_PUT_REPLAY) and
# the first 8 bytes of the jump the mod writes there (wifisync_mod.c ws_jump_head).
CON_PUT_REPLAY = bytes.fromhex("2de9f0410d4600af04464049")
JUMP_HEAD = bytes.fromhex("dff804f000bf00bf")
# glibc elf/get-dynamic-info.h: the d_ptr tags it moves by l_addr when l_addr != 0
# (DT_PLTGOT, DT_HASH, DT_STRTAB, DT_SYMTAB, DT_RELA, DT_REL, DT_JMPREL, DT_VERSYM, DT_GNU_HASH).
GLIBC_PTR_TAGS = {3, 4, 5, 6, 7, 17, 23, 0x6FFFFFF0, 0x6FFFFEF5}
LIBS = {
    "mpr": ("usr/lib/libmpr.so", "/usr/lib/libmpr.so", "libmpr.so"),
    "fsys": ("usr/lib/libInfraFsys.so", "/usr/lib/libInfraFsys.so", "libInfraFsys.so"),
    "imelf": ("usr/bin/im.elf", "/usr/bin/im.elf", "im.elf"),
    "backup": ("usr/lib/libbackup.so", "/usr/lib/libbackup.so", "libbackup.so"),
}
FSYS_SITES = ["FSYS_OPEN", "FSYS_READ", "FSYS_CLOSE", "FSYS_STAT", "FSYS_FINDFIRST", "FSYS_FINDNEXT"]
FSYS_NAMES = ["Fsys_Open", "Fsys_Read", "Fsys_Close", "Fsys_Stat", "Fsys_FindFirst", "Fsys_FindNext"]
# Load bases, page-aligned, all well above any library's size (the resolver refuses a base
# so low that both readings of .dynamic would fit). The first of each is the ILCE-6400
# reference layout's (tools/native_camera/mlv2/reference_layout_ilce6400.txt).
BASES = {"mpr": [0x07144000, 0x2A5F3000], "fsys": [0x06A6F000, 0x1B000000], "backup": [0x0401E000, 0x30200000]}
FAKE_LIBC = (0x04100000, 0x04230000)
RS_DYN = {1: "same", 2: "file", 3: "relocated"}


# ------------------------------------------------------------------ ELF layout (data only)

class Elf:
    """Program headers, dynamic table and relocations of a 32- or 64-bit little-endian ELF."""

    def __init__(self, data: bytes):
        if data[:4] != b"\x7fELF" or data[5] != 1:
            raise ValueError("not a little-endian ELF")
        self.data = data
        self.cls = data[4]
        if self.cls == 1:
            self.type, = struct.unpack_from("<H", data, 16)
            phoff, = struct.unpack_from("<I", data, 28)
            phentsize, phnum = struct.unpack_from("<HH", data, 42)
            fmt = "<8I"
        else:
            self.type, = struct.unpack_from("<H", data, 16)
            phoff, = struct.unpack_from("<Q", data, 32)
            phentsize, phnum = struct.unpack_from("<HH", data, 54)
            fmt = None
        self.phdrs = []
        for i in range(phnum):
            o = phoff + i * phentsize
            if self.cls == 1:
                t, off, va, _, fsz, msz, fl, _ = struct.unpack_from(fmt, data, o)
            else:
                t, fl, off, va, _, fsz, msz, _ = struct.unpack_from("<IIQQQQQQ", data, o)
            self.phdrs.append((t, off, va, fsz, msz, fl))
        self.loads = [p for p in self.phdrs if p[0] == 1]

    def file_off(self, va: int, n: int = 1) -> int | None:
        for _, off, lva, fsz, _, _ in self.loads:
            if lva <= va and va + n <= lva + fsz:
                return off + va - lva
        return None

    def dynamic(self) -> list[tuple[int, int, int]]:
        """(file offset of the entry, tag, value) of .dynamic, 32-bit files only."""
        dyn = [p for p in self.phdrs if p[0] == 2]
        if self.cls != 1 or len(dyn) != 1:
            return []
        out = []
        _, off, _, fsz, _, _ = dyn[0]
        for k in range(fsz // 8):
            tag, val = struct.unpack_from("<II", self.data, off + k * 8)
            out.append((off + k * 8, tag, val))
            if tag == 0:
                break
        return out

    def relocations(self) -> list[tuple[int, int, int]]:
        """(r_offset, type, symbol index) of DT_REL and DT_JMPREL, 32-bit files only."""
        tags = {t: v for _, t, v in self.dynamic()}
        out = []
        for tab, size in ((17, 18), (23, 2)):
            if tab in tags and size in tags:
                o = self.file_off(tags[tab], tags[size])
                if o is None:
                    continue
                for k in range(tags[size] // 8):
                    r_off, info = struct.unpack_from("<II", self.data, o + k * 8)
                    out.append((r_off, info & 0xFF, info >> 8))
        return out


class Layout:
    """One file mapped the way ld.so maps it, at `base` (ignored for ET_EXEC)."""

    def __init__(self, data: bytes, path: str, base: int, relocate_dynamic: bool):
        self.elf = Elf(data)
        self.path = path
        loads = self.elf.loads
        first_page = loads[0][2] & ~(PAGE - 1)
        self.bias = 0 if self.elf.type == 2 else base - first_page
        self.base = first_page + self.bias
        self.regions = []      # [addr, bytearray, perms, file offset]
        self.lines = []
        prev_end = None
        for _, off, va, fsz, msz, fl in loads:
            start = (va & ~(PAGE - 1)) + self.bias
            end = ((va + fsz + PAGE - 1) & ~(PAGE - 1)) + self.bias
            o0 = off - (va & (PAGE - 1))
            mem = bytearray(end - start)
            chunk = data[o0:o0 + (va + fsz - (va & ~(PAGE - 1)))]
            mem[:len(chunk)] = chunk
            perms = ("r" if fl & 4 else "-") + ("w" if fl & 2 else "-") + ("x" if fl & 1 else "-") + "p"
            if prev_end is not None and start > prev_end:       # the gap ld.so leaves PROT_NONE
                self.lines.append(f"{prev_end:08x}-{start:08x} ---p {max(0, o0 - (start - prev_end)):08x} b3:0f 4242       {path}")
            self.lines.append(f"{start:08x}-{end:08x} {perms} {o0:08x} b3:0f 4242       {path}")
            self.regions.append([start, mem, perms, o0])
            bss_end = ((va + msz + PAGE - 1) & ~(PAGE - 1)) + self.bias
            if bss_end > end:
                self.lines.append(f"{end:08x}-{bss_end:08x} rw-p 00000000 00:00 0 ")
            prev_end = max(end, bss_end)
        if self.elf.cls == 1:
            self._relocate(relocate_dynamic)
        self.relocated_dynamic = relocate_dynamic and self.bias != 0

    def at(self, a: int) -> tuple[bytearray, int] | None:
        for start, mem, _, _ in self.regions:
            if start <= a < start + len(mem):
                return mem, a - start
        return None

    def u32(self, a: int) -> int:
        mem, o = self.at(a)
        return struct.unpack_from("<I", mem, o)[0]

    def put32(self, a: int, v: int) -> None:
        hit = self.at(a)
        if hit:
            struct.pack_into("<I", hit[0], hit[1], v & 0xFFFFFFFF)

    def _relocate(self, relocate_dynamic: bool) -> None:
        b = self.bias
        for r_off, typ, sym in self.elf.relocations():
            a = r_off + b
            if self.at(a) is None:
                continue
            if typ == 23 or (typ == 22 and b):             # R_ARM_RELATIVE, lazy JUMP_SLOT
                self.put32(a, self.u32(a) + b)
            elif typ in (2, 21):                           # ABS32, GLOB_DAT: an address elsewhere
                self.put32(a, 0x7E000000 + 4 * sym)
        if relocate_dynamic and b:
            for off, tag, val in self.elf.dynamic():
                if tag in GLIBC_PTR_TAGS:
                    va = self._va_of_file_off(off)
                    if va is not None:
                        self.put32(va + 4 + b, val + b)

    def _va_of_file_off(self, off: int) -> int | None:
        for _, o, va, fsz, _, _ in self.elf.loads:
            if o <= off < o + fsz:
                return va + off - o
        return None

    def maps_text(self) -> str:
        other = [f"{FAKE_LIBC[0]:08x}-{FAKE_LIBC[1]:08x} r-xp 00000000 b3:07 477        /lib/libc-2.11.2.so",
                 "00008000-0000d000 r-xp 00000000 b3:0f 22000      /usr/bin/other.elf"]
        return "\n".join(other + self.lines) + "\n"

    def write(self, d: Path) -> list[str]:
        """Write the maps text and one file per readable region; the run-mode arguments."""
        d.mkdir(parents=True, exist_ok=True)
        (d / "maps.txt").write_text(self.maps_text(), encoding="ascii")
        args = ["--path", self.path, "--maps", str(d / "maps.txt")]
        for k, (start, mem, perms, _) in enumerate(self.regions):
            if perms[0] != "r":
                continue
            p = d / f"region{k}.bin"
            p.write_bytes(bytes(mem))
            args += ["--region", f"{start:x}:{p}"]
        return args


# ------------------------------------------------------------------ inputs

def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def cache_dir() -> Path | None:
    env = os.environ.get("FW_PROFILES_CACHE")
    if env:
        return Path(env)
    try:
        from tools.fw_profiles import ingest  # noqa: PLC0415  (present once tools/fw-profiles is merged)
        return ingest.default_cache()
    except ImportError:
        return None


def firmware_sets() -> tuple[list[dict], list[str]]:
    """Cached sets, plus the flat folders of WIFISYNC_FIRMWARE_DIRS; notes on what was seen."""
    sets, notes = [], []
    cache = cache_dir()
    extra = [Path(d) for d in os.environ.get("WIFISYNC_RESOLVER_EXTRA", "").split(os.pathsep) if d]
    if cache and cache.is_dir():
        for d in sorted(cache.iterdir()):
            if d.name.startswith("_"):
                if d.is_dir():
                    notes.append(f"{d.name}: not a set (tools/fw_profiles skips '_' folders); "
                                 f"files: {', '.join(sorted(p.name for p in d.iterdir()))}")
                continue
            if not (d / "usr").is_dir():
                continue
            files = {k: d / rel for k, (rel, _, _) in LIBS.items() if (d / rel).is_file()}
            for e in extra:
                p = e / d.name / LIBS["backup"][0]
                if "backup" not in files and p.is_file():
                    files["backup"] = p
            prof = d / "profile.json"
            sets.append({"id": d.name, "dir": d, "files": files, "oracle": prof if prof.is_file() else None,
                         "identity": json.loads((d / "identity.json").read_text()) if (d / "identity.json").is_file() else {}})
    by_sha = {sha256(s["files"]["mpr"]): s for s in sets if "mpr" in s["files"]}
    for d in [Path(x) for x in os.environ.get("WIFISYNC_FIRMWARE_DIRS", "").split(os.pathsep) if x]:
        if not d.is_dir():
            continue
        files = {}
        for k, (rel, _, name) in LIBS.items():
            for cand in (d / name, d / rel, d / "lib" / name, d / "bin" / name):
                if cand.is_file():
                    files[k] = cand
                    break
        if "mpr" not in files:
            continue
        twin = by_sha.get(sha256(files["mpr"]))
        label = f"folder {d.name}" + (f" (same libmpr.so as {twin['id']})" if twin else "")
        sets.append({"id": label, "dir": twin["dir"] if twin else None, "files": files,
                     "oracle": twin["oracle"] if twin else None,
                     "identity": twin["identity"] if twin else {}})
    return sets, notes


def camera_profiles() -> dict[str, dict]:
    """libmpr.so SHA-256 -> committed camera profile."""
    out = {}
    for p in sorted(CAMERA_PROFILES.glob("*.json")):
        prof = json.loads(p.read_text(encoding="utf-8"))
        out[prof["files"]["libmpr.so"]["sha256"]] = prof
    return out


# Fsys_Open .. Fsys_FindNext sizes of each family's members (the signature table's).
FSYS_FAMILY_SIZES = {1: [2192, 552, 512, 448, 444, 356], 2: [256, 540, 200, 480, 492, 360]}


def sig_runs() -> dict[str, list[tuple[int, int]]]:
    """The runs of each compiled signature, read back from wifisync_resolver_sigs.h, by name;
    a name met again (the six Fsys entries of family B) is keyed "B:<name>"."""
    text = SIGS_H.read_text(encoding="utf-8")
    sigs = re.findall(r'\{ "([^"]+)", (\d+)u, (\d+)u, 0x[0-9a-f]+u, 0x[0-9a-f]+u, (\d+)u, (\d+)u \}', text)
    runs_text = text[text.index("rs_sig_runs[RS_SIG_RUNS]"):]
    runs = [(int(a), int(b)) for a, b in re.findall(r"\{ (\d+)u, (\d+)u \}", runs_text)]
    out: dict[str, list[tuple[int, int]]] = {}
    for name, _, _, first, count in sigs:
        out["B:" + name if name in out else name] = runs[int(first):int(first) + int(count)]
    return out


def pyelf_symbol(path: Path, name: str) -> dict | None:
    from elftools.elf.elffile import ELFFile  # noqa: PLC0415
    with open(path, "rb") as fh:
        e = ELFFile(fh)
        s = [x for x in e.get_section_by_name(".dynsym").iter_symbols() if x.name == name and x["st_shndx"] != "SHN_UNDEF"]
        return {"value": s[0]["st_value"], "size": s[0]["st_size"]} if len(s) == 1 else None


def pyelf_jump_slot(path: Path, name: str) -> int | None:
    from elftools.elf.elffile import ELFFile  # noqa: PLC0415
    from elftools.elf.relocation import RelocationSection  # noqa: PLC0415
    with open(path, "rb") as fh:
        e = ELFFile(fh)
        ds = e.get_section_by_name(".dynsym")
        hits = [r["r_offset"] for s in e.iter_sections() if isinstance(s, RelocationSection)
                for r in s.iter_relocations() if r["r_info_type"] == 22 and ds.get_symbol(r["r_info_sym"]).name == name]
        return hits[0] if len(hits) == 1 else None


# ------------------------------------------------------------------ the driver

SANITIZE = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]


def compiler() -> str | None:
    return os.environ.get("CC") or shutil.which("cc") or shutil.which("gcc")


def sanitizers_available(cc: str) -> bool:
    """Whether `cc` builds and runs a program with AddressSanitizer and UBSan."""
    with tempfile.TemporaryDirectory() as tmp:
        src, exe = Path(tmp) / "t.c", Path(tmp) / "t"
        src.write_text("int main(void) { return 0; }\n")
        try:
            subprocess.run([cc, *SANITIZE, str(src), "-o", str(exe)], check=True, capture_output=True, timeout=120)
            return subprocess.run([str(exe)], capture_output=True, timeout=60).returncode == 0
        except (OSError, subprocess.SubprocessError):
            return False


def build_driver(out: Path = OUT, sanitize: bool | None = None) -> Path:
    """Build test_resolver_host; with AddressSanitizer and UBSan unless the compiler has none
    (sanitize=None) or sanitize=False."""
    out.mkdir(parents=True, exist_ok=True)
    exe = out / "test_resolver_host"
    cc = compiler() or "cc"
    if sanitize is None:
        sanitize = sanitizers_available(cc)
    flags = ["-std=c11", "-g", "-O1", "-Wall", "-Wextra", "-Werror"]
    if sanitize:
        flags += SANITIZE
    subprocess.run([cc, *flags, "-I", str(MOD), "-o", str(exe), str(MOD / "wifisync_resolver.c"),
                    str(MOD / "test_resolver_host.c")], check=True)
    return exe


def run(exe: Path, kind: str, args: list[str], extra: list[str] = ()) -> dict:
    p = subprocess.run([str(exe), "run", "--kind", kind, *args, *extra], capture_output=True, text=True, timeout=600)
    if p.returncode != 0 or "ERROR: AddressSanitizer" in p.stderr or "runtime error" in p.stderr:
        raise RuntimeError(f"driver failed ({p.returncode}): {p.stderr[-2000:]}")
    return json.loads(p.stdout.strip().splitlines()[-1])


# ------------------------------------------------------------------ comparisons

class Rows:
    def __init__(self):
        self.items: list[dict] = []

    def add(self, set_id: str, item: str, status: str, detail: str = "") -> None:
        self.items.append({"set": set_id, "item": item, "status": status, "detail": detail})

    def eq(self, set_id: str, item: str, got, want, source: str) -> None:
        if want is None:
            self.add(set_id, item, "skipped", f"{source}: no value")
        elif got == want:
            self.add(set_id, item, "equal", f"{source}: {fmt(want)}")
        else:
            self.add(set_id, item, "differs", f"resolver {fmt(got)}, {source} {fmt(want)}")


def fmt(v) -> str:
    if isinstance(v, int):
        return f"0x{v:08x}"
    if isinstance(v, list):
        return "[" + ", ".join(fmt(x) for x in v) + "]"
    return str(v)


def hexv(s) -> int | None:
    return None if s is None else int(s, 16)


def live_oracle() -> dict | None:
    """tools/fw_profiles itself, when it can be imported: from this checkout once it is merged,
    or from the checkout FW_PROFILES_SRC names (its tools/ folder is added after this one's,
    so tools.wifisync_hook_profile stays this checkout's). None: the cached profile.json
    tools/fw_profiles wrote is the oracle instead. It writes nothing."""
    src = os.environ.get("FW_PROFILES_SRC")
    try:
        import tools  # noqa: PLC0415
        if src and str(Path(src) / "tools") not in list(tools.__path__):
            tools.__path__.append(str(Path(src) / "tools"))
        from tools.fw_profiles import catalog, learn, resolve, wifisync  # noqa: PLC0415
    except ImportError:
        return None
    cache = cache_dir()
    learned = cache / "_learned.json" if cache else None
    if not learned or not learned.is_file():
        return None
    return {"cat": catalog.load(), "learned": json.loads(learned.read_text(encoding="utf-8")), "learn": learn,
            "resolve": resolve, "check": wifisync.check, "memo": {}}


def _wifisync_part(prof: dict) -> tuple:
    sites = {k: v.get("value") for k, v in prof["sites"].items() if k.startswith("WiFiSync.")}
    susp = [(i.get("ranges"), i.get("got")) for i in prof["wifisync"]["items"] if i["name"].startswith("suspend")]
    return sites, susp


def oracle_profile(set_: dict, rows: Rows, live: dict | None = None) -> dict | None:
    """The oracle's profile of this set: tools/fw_profiles run now when `live` (and then also
    compared with its cached profile.json), else the cached profile.json. Either is refused
    unless it names these very files (SHA-256)."""
    prof = json.loads(set_["oracle"].read_text(encoding="utf-8")) if set_["oracle"] else None
    if live and set_.get("dir"):
        d = set_["dir"]
        if d not in live["memo"]:
            live["memo"][d] = live["resolve"].resolve_body(live["learn"].Body(d), live["cat"], live["learned"],
                                                           live["check"])
        fresh = live["memo"][d]
        if prof is not None:
            rows.add(set_["id"], "oracle run now = its cached profile.json",
                     "equal" if _wifisync_part(fresh) == _wifisync_part(prof) else "differs", "WiFiSync sites and suspend")
        prof = fresh
    if prof is None:
        return None
    for k, (_, _, name) in LIBS.items():
        if k in set_["files"] and name in prof.get("files", {}):
            if prof["files"][name]["sha256"] != sha256(set_["files"][k]):
                rows.add(set_["id"], f"oracle {name}", "differs", "the oracle's profile is of another file")
                return None
    return prof


def susp_item(prof: dict | None) -> dict | None:
    if not prof:
        return None
    for it in prof["wifisync"]["items"]:
        if it["name"].startswith("suspend hook") and it.get("status") == "ok":
            return it
    return None


class SetCheck:
    """What every library check of one set needs."""

    def __init__(self, exe: Path, set_: dict, work: Path, rows: Rows, fuzz: int, forms_seen: dict,
                 live: dict | None):
        self.exe, self.files, self.work, self.rows, self.fuzz = exe, set_["files"], work, rows, fuzz
        self.sid = set_["id"]
        self.forms_seen = forms_seen
        self.prof = oracle_profile(set_, rows, live)
        self.sites = self.prof["sites"] if self.prof else {}
        self.cam = camera_profiles().get(sha256(self.files["mpr"])) if "mpr" in self.files else None
        self.runs = sig_runs()

    def seen(self, form: int | None, where: str) -> None:
        self.forms_seen.setdefault(RS_DYN.get(form, "?"), []).append(f"{self.sid} {where}")


def check_mpr(c: SetCheck) -> None:
    """ConPutWriteStill in libmpr.so: every layout, then the refusals and the mod's own jump."""
    exe, sid, rows, fuzz = c.exe, c.sid, c.rows, c.fuzz
    work, prof, sites, cam, runs = c.work, c.prof, c.sites, c.cam, c.runs
    data = c.files["mpr"].read_bytes()
    want = hexv(sites.get("WiFiSync.CON_PUT", {}).get("value")) if prof else None
    if Elf(data).cls != 1:
        r = run(exe, "mpr", Layout(data, LIBS["mpr"][1], BASES["mpr"][0], True).write(work / "mpr"),
                ["--orig", CON_PUT_REPLAY.hex()])
        ok = r["rc"] == "class"
        rows.add(sid, "ConPutWriteStill", "equal" if ok and want is None else "differs",
                 f"resolver refuses ({r['rc']}); tools/fw_profiles: {sites.get('WiFiSync.CON_PUT', {}).get('confidence')}")
    else:
        for base in BASES["mpr"]:
            for reloc in (False, True):
                lay = Layout(data, LIBS["mpr"][1], base, reloc)
                r = run(exe, "mpr", lay.write(work / "mpr"), ["--orig", CON_PUT_REPLAY.hex()])
                tag = f"ConPutWriteStill @{base:08x} {'relocated' if reloc else 'file'} .dynamic"
                c.seen(r.get("dyn_form"), f"libmpr.so @{base:08x}")
                if r["rc"] != "ok":
                    rows.add(sid, tag, "differs", f"resolver refused: {r['rc']}")
                    continue
                want_form = 3 if reloc else 2
                rows.eq(sid, tag + " form", RS_DYN[r["dyn_form"]], RS_DYN[want_form], "layout")
                rows.eq(sid, tag, r["site"], want, "tools/fw_profiles")
                file_word = struct.unpack_from("<I", data, Elf(data).file_off(r["site"] + 0x10C, 4))[0]
                rows.eq(sid, tag + " literal word", r["literal_word"] - lay.bias, file_word, "file word")
                rows.eq(sid, tag + " literal relocated", r["literal_form"], 3, "layout (R_ARM_RELATIVE applied)")
                if cam:
                    rows.eq(sid, tag + " vs camera profile", r["site"], hexv(cam["sites"]["WiFiSync.CON_PUT"]["value"]),
                            f"camera_profiles/{cam['id']}.json")
                    rows.eq(sid, tag + " literal vs camera profile", r["literal_word"] - lay.bias,
                            hexv(cam["sites"]["WiFiSync.CON_PUT"]["literal_word"]), f"camera_profiles/{cam['id']}.json")
        # refusals and the mod's own jump, on the reference layout
        lay = Layout(data, LIBS["mpr"][1], BASES["mpr"][0], True)
        args = lay.write(work / "mpr")
        base_r = run(exe, "mpr", args, ["--orig", CON_PUT_REPLAY.hex()])
        site = lay.bias + base_r["site"]
        jump = JUMP_HEAD + struct.pack("<I", 0x50000001)
        cr = runs[next(n for n in runs if "ConPutWriteStill" in n)]
        fixed = {o for off, ln in cr for o in range(off, off + ln)}
        fixed_off = next(o for o in range(16, 304) if o in fixed)
        free_off = next(o for o in range(16, 304) if o not in fixed and not 0x10C <= o < 0x110)
        cases = [
            ("our jump installed", ["--set", f"{site:x}:{jump.hex()}", "--jump", jump.hex()], "ok"),
            ("our jump, not announced", ["--set", f"{site:x}:{jump.hex()}"], "site"),
            (f"fixed byte +{fixed_off:#x} changed", ["--xor", f"{site + fixed_off:x}:20"], "sig"),
            (f"masked byte +{free_off:#x} changed", ["--xor", f"{site + free_off:x}:20"], "ok"),
            ("literal word +4", ["--set", f"{site + 0x10C:x}:" + struct.pack('<I', lay.u32(site + 0x10C) + 4).hex()], "literal"),
        ]
        for name, extra, want_rc in cases:
            r = run(exe, "mpr", args, ["--orig", CON_PUT_REPLAY.hex(), *extra])
            ok = r["rc"] == want_rc and (want_rc != "ok" or r["site"] == base_r["site"])
            if name == "our jump installed":
                ok = ok and r["site_state"] == 2
            rows.add(sid, f"ConPutWriteStill: {name}", "equal" if ok else "differs",
                     f"resolver {r['rc']}, expected {want_rc}")
        if fuzz:
            r = run(exe, "mpr", args, ["--orig", CON_PUT_REPLAY.hex(), "--fuzz", str(fuzz), "--seed", "7"])
            rows.add(sid, f"libmpr.so fuzz {fuzz}", "equal", "no fault; " + json.dumps(r["reasons"]))


def check_fsys(c: SetCheck) -> None:
    """The six Fsys entries of libInfraFsys.so: addresses by name, then the family check."""
    exe, sid, rows, fuzz = c.exe, c.sid, c.rows, c.fuzz
    work, prof, sites, cam, runs = c.work, c.prof, c.sites, c.cam, c.runs
    data = c.files["fsys"].read_bytes()
    want = [hexv(sites.get(f"WiFiSync.{s}", {}).get("value")) for s in FSYS_SITES] if prof else [None] * 6
    if Elf(data).cls != 1:
        r = run(exe, "fsys", Layout(data, LIBS["fsys"][1], BASES["fsys"][0], True).write(work / "fsys"))
        rows.add(sid, "Fsys", "equal" if r["rc"] == "class" else "differs",
                 f"resolver refuses ({r['rc']}); tools/fw_profiles: "
                 f"{sites.get('WiFiSync.FSYS_OPEN', {}).get('confidence')}")
    else:
        sizes = [pyelf_symbol(c.files["fsys"], n)["size"] for n in FSYS_NAMES]
        family = next((f for f, fs in FSYS_FAMILY_SIZES.items() if fs == sizes), 0)
        for base in BASES["fsys"]:
            for reloc in (False, True):
                lay = Layout(data, LIBS["fsys"][1], base, reloc)
                r = run(exe, "fsys", lay.write(work / "fsys"))
                tag = f"Fsys @{base:08x} {'relocated' if reloc else 'file'} .dynamic"
                c.seen(r.get("dyn_form"), f"libInfraFsys.so @{base:08x}")
                if r.get("open") != "ok":
                    rows.add(sid, tag, "differs", f"open refused: {r['open']}")
                    continue
                rows.eq(sid, tag + " addresses by name", r["addr"], want if prof else None, "tools/fw_profiles")
                if family:
                    rows.eq(sid, tag + " family", f"{r['rc']} family={r['family']}", f"ok family={family}",
                            f"family {'AB'[family - 1]} expected")
                else:
                    rows.eq(sid, tag + " family", f"{r['rc']} fn={r['fn']} why={r['why']}", "family fn=0 why=sym_size",
                            "neither family: refused at Fsys_Open's size")
                if cam:
                    rows.eq(sid, tag + " vs camera profile", r["addr"],
                            [hexv(cam["sites"][f"WiFiSync.{s}"]["value"]) for s in FSYS_SITES],
                            f"camera_profiles/{cam['id']}.json")
        if family:
            lay = Layout(data, LIBS["fsys"][1], BASES["fsys"][0], True)
            args = lay.write(work / "fsys")
            r0 = run(exe, "fsys", args)
            for k, n in enumerate(FSYS_NAMES):
                fixed = [o for off, ln in runs[n if family == 1 else "B:" + n] for o in range(off, off + ln)]
                off = fixed[len(fixed) // 2]
                r = run(exe, "fsys", args, ["--xor", f"{lay.bias + r0['addr'][k] + off:x}:01"])
                ok = r["rc"] == "family" and r["fn"] == k and r["why"] == "sig"
                rows.add(sid, f"Fsys: {n} byte +{off:#x} changed", "equal" if ok else "differs",
                         f"resolver {r['rc']} fn={r['fn']} why={r['why']}")
        if fuzz:
            lay = Layout(data, LIBS["fsys"][1], BASES["fsys"][0], True)
            r = run(exe, "fsys", lay.write(work / "fsys"), ["--fuzz", str(fuzz), "--seed", "11"])
            rows.add(sid, f"libInfraFsys.so fuzz {fuzz}", "equal", "no fault; " + json.dumps(r["reasons"]))


def check_imelf(c: SetCheck) -> None:
    """The /sys/power/state writer of im.elf: GOT slots, string, literal and load."""
    exe, sid, rows, fuzz, work, prof, cam = c.exe, c.sid, c.rows, c.fuzz, c.work, c.prof, c.cam
    data = c.files["imelf"].read_bytes()
    lay = Layout(data, LIBS["imelf"][1], 0, True)
    args = lay.write(work / "imelf")
    r = run(exe, "imelf", args)
    it = susp_item(prof)
    if Elf(data).cls != 1:
        rows.add(sid, "suspend writer", "equal" if r["rc"] == "class" and not it else "differs",
                 f"resolver refuses ({r['rc']}); tools/fw_profiles: {'ok' if it else 'manual'}")
    elif r["rc"] != "ok":
        rows.add(sid, "suspend writer", "differs", f"resolver refused at step {r.get('step')}: {r['rc']}")
    else:
        c.seen(r["dyn_form"], "im.elf")
        rg = it["ranges"] if it else {}
        rows.eq(sid, "im.elf GOT open", r["open_slot"], hexv(it["got"]["open"]) if it else None, "tools/fw_profiles")
        rows.eq(sid, "im.elf GOT close", r["close_slot"], hexv(it["got"]["close"]) if it else None, "tools/fw_profiles")
        rows.eq(sid, "im.elf GOT write", r["write_slot"], pyelf_jump_slot(c.files["imelf"], "write"), "pyelftools")
        rows.eq(sid, "im.elf /sys/power/state", r["path"], hexv(rg.get("path", {}).get("addr")), "tools/fw_profiles")
        rows.eq(sid, "im.elf open@plt", r["open_plt"], hexv(rg.get("open_plt", {}).get("addr")), "tools/fw_profiles")
        rows.eq(sid, "im.elf close@plt", r["close_plt"], hexv(rg.get("close_plt", {}).get("addr")), "tools/fw_profiles")
        if "suspend_fn" in rg:
            lo, n = hexv(rg["suspend_fn"]["addr"]), rg["suspend_fn"]["len"]
            rows.eq(sid, "im.elf literal and load inside the suspend function",
                    lo <= r["literal"] < lo + n and lo <= r["ldr"] < lo + n, True,
                    f"tools/fw_profiles suspend_fn {lo:#x}+{n}")
        rows.eq(sid, "im.elf GOT words lazy", (r["open_state"], r["close_state"]), (1, 1), "layout")
        if cam and sha256(c.files["imelf"]) == cam["suspend_hook"]["im_elf"]["sha256"]:
            sh = cam["suspend_hook"]
            rows.eq(sid, "im.elf vs camera profile", (r["open_slot"], r["close_slot"], r["path"]),
                    (hexv(sh["got"]["open"]), hexv(sh["got"]["close"]),
                     hexv(next(x["addr"] for x in sh["ranges"] if x["name"] == "path"))),
                    f"camera_profiles/{cam['id']}.json")
        elif cam:
            rows.add(sid, "im.elf vs camera profile", "skipped", "the profile names another im.elf")
        libc_addr = FAKE_LIBC[0] + 0x1234
        bound = ["--set", f"{r['open_slot']:x}:{struct.pack('<I', libc_addr).hex()}",
                 "--set", f"{r['close_slot']:x}:{struct.pack('<I', libc_addr + 0x40).hex()}"]
        rb = run(exe, "imelf", args, [*bound, "--libc", f"{FAKE_LIBC[0]:x}:{FAKE_LIBC[1]:x}"])
        rows.eq(sid, "im.elf GOT words bound into libc", (rb["rc"], rb.get("open_state"), rb.get("close_state")),
                ("ok", 2, 2), "layout")
        rn = run(exe, "imelf", args, [*bound, "--libc", "50000000:50100000"])
        rows.eq(sid, "im.elf GOT words bound elsewhere", (rn["rc"], rn.get("step")), ("got_word", 2), "layout")
        if fuzz:
            r = run(exe, "imelf", args, ["--fuzz", str(fuzz), "--seed", "13"])
            rows.add(sid, f"im.elf fuzz {fuzz}", "equal", "no fault; " + json.dumps(r["reasons"]))


def check_backup(c: SetCheck) -> None:
    """Backup_read_4Byte in libbackup.so, against pyelftools."""
    exe, sid, rows, work = c.exe, c.sid, c.rows, c.work
    data = c.files["backup"].read_bytes()
    if Elf(data).cls != 1:
        r = run(exe, "backup", Layout(data, LIBS["backup"][1], BASES["backup"][0], True).write(work / "backup"))
        rows.add(sid, "Backup_read_4Byte", "equal" if r["rc"] == "class" else "differs",
                 f"resolver refuses ({r['rc']}): 64-bit library")
    else:
        want = pyelf_symbol(c.files["backup"], "Backup_read_4Byte")
        for base in BASES["backup"]:
            for reloc in (False, True):
                lay = Layout(data, LIBS["backup"][1], base, reloc)
                r = run(exe, "backup", lay.write(work / "backup"))
                c.seen(r.get("dyn_form"), f"libbackup.so @{base:08x}")
                rows.eq(sid, f"Backup_read_4Byte @{base:08x} {'relocated' if reloc else 'file'} .dynamic",
                        (r["rc"], r.get("value"), r.get("size")), ("ok", want["value"], want["size"]) if want else None,
                        "pyelftools (tools/fw_profiles has no such site)")


def check_set(exe: Path, set_: dict, work: Path, rows: Rows, fuzz: int, forms_seen: dict,
              live: dict | None = None) -> None:
    c = SetCheck(exe, set_, work, rows, fuzz, forms_seen, live)
    for kind, fn in (("mpr", check_mpr), ("fsys", check_fsys), ("imelf", check_imelf), ("backup", check_backup)):
        if kind in c.files:
            fn(c)
    if "backup" not in c.files:
        rows.add(c.sid, "Backup_read_4Byte", "skipped", "no libbackup.so for this set (WIFISYNC_RESOLVER_EXTRA)")


def check_all(fuzz: int = 0, exe: Path | None = None, log=print) -> dict:
    sets, notes = firmware_sets()
    rows = Rows()
    forms: dict[str, list[str]] = {}
    if not sets:
        return {"sets": [], "notes": notes, "rows": [], "forms": {}, "skipped": "no firmware set found"}
    exe = exe or build_driver()
    live = live_oracle()
    with tempfile.TemporaryDirectory(prefix="wifisync-resolver-") as tmp:
        for s in sets:
            log(f"set {s['id']}: {', '.join(sorted(s['files']))}")
            check_set(exe, s, Path(tmp) / re.sub(r"[^A-Za-z0-9_.-]", "_", s["id"]), rows, fuzz, forms, live)
    return {"oracle": "tools/fw_profiles run now" if live else "the profile.json tools/fw_profiles cached",
            "sets": [{"id": s["id"], "files": sorted(s["files"]), "oracle": bool(s["oracle"]),
                      "system_version": s["identity"].get("system_version")} for s in sets],
            "notes": notes, "rows": rows.items, "forms": {k: sorted(set(v)) for k, v in forms.items()}}


def table(result: dict) -> str:
    lines = []
    by_set: dict[str, dict[str, int]] = {}
    for r in result["rows"]:
        c = by_set.setdefault(r["set"], {"equal": 0, "differs": 0, "skipped": 0})
        c[r["status"]] += 1
    for sid, c in by_set.items():
        lines.append(f"{sid}: equal {c['equal']}, differs {c['differs']}, skipped {c['skipped']}")
    return "\n".join(lines)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--fuzz", type=int, default=0, help="random corruptions per library (restored each time)")
    ap.add_argument("--receipt", type=Path, default=OUT / "receipt.json")
    ap.add_argument("--verbose", action="store_true")
    a = ap.parse_args(argv)
    res = check_all(a.fuzz)
    for n in res["notes"]:
        print("NOTE " + n)
    if res["sets"]:
        print(f"oracle: {res['oracle']}")
    if not res["sets"]:
        print("SKIP no firmware set found (FW_PROFILES_CACHE, WIFISYNC_FIRMWARE_DIRS)")
        return 0
    for r in res["rows"]:
        if a.verbose or r["status"] != "equal":
            print(f"{r['status'].upper():8} {r['set']}: {r['item']}  {r['detail']}")
    print(table(res))
    for form, where in res["forms"].items():
        print(f".dynamic read as '{form}': {len(where)} layouts")
    a.receipt.parent.mkdir(parents=True, exist_ok=True)
    a.receipt.write_text(json.dumps(res, indent=1) + "\n", encoding="utf-8")
    bad = sum(1 for r in res["rows"] if r["status"] == "differs")
    print(f"rows={len(res['rows'])} differs={bad}")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
