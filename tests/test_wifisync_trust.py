"""Builds and runs the WiFiSync identity and trust checks (mods/wifisync/wifisync_trust*.c).

wifisync_trust.c decides how far ON may go on a body: the validated
(body code, build) list, the dry run, allow_untested. Its checks are
freestanding like the core's (wifisync_checks.c):

* on the host with gcc (Linux or macOS): every check of
  wifisync_trust_checks.c;
* with arm-linux-gnueabi-gcc (skipped without it): wifisync_trust.c built with
  the mod's flags (build_wsl.sh) has no absolute or GOT relocation, calls no
  runtime helper and has no TBB/TBH jump table; the checks link with
  -nostdlib and, when `unicorn` is importable, run on Cortex-A5 Thumb.
"""
from __future__ import annotations

import re
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MOD = ROOT / "mods" / "wifisync"
SOURCES = ("wifisync_core.c", "wifisync_trust.c", "wifisync_trust_checks.c")

# The flags build_wsl.sh gives the mod's objects.
MOD_FLAGS = ["-mthumb", "-mcpu=cortex-a5", "-mno-unaligned-access", "-mfpu=vfpv3-d16",
             "-mfloat-abi=softfp", "-O2", "-ffreestanding", "-fno-builtin", "-nostdlib",
             "-fno-stack-protector", "-fno-tree-vectorize", "-fno-unwind-tables",
             "-fno-asynchronous-unwind-tables", "-Wall", "-Wextra", "-Werror", "-fpie",
             "-fvisibility=hidden"]
# The flags build_checks_arm_wsl.sh gives the check binary Unicorn runs.
CHECK_FLAGS = ["-mthumb", "-mcpu=cortex-a5", "-mfloat-abi=soft", "-mgeneral-regs-only", "-O2",
               "-ffreestanding", "-fno-builtin", "-fno-common", "-nostdlib", "-fno-stack-protector",
               "-Wall", "-Wextra", "-Werror"]
BAD_RELOC = re.compile(r"R_ARM_(ABS32|GOT|TARGET1|PLT32|JUMP_SLOT|GLOB_DAT|MOV32|PREL31)")
CORE_HELPERS = {"ws_memset", "ws_strlen", "ws_streq"}
BASE = 0x40000000
STOP = 0x40F00000


def run(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, check=True, capture_output=True, text=True, timeout=120, **kw)


@unittest.skipUnless(shutil.which("gcc"), "needs gcc")
class TrustHostTest(unittest.TestCase):
    def test_trust_checks(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wifisync-trust-") as tmp:
            exe = Path(tmp) / "trust_checks"
            try:
                run(["gcc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2", "-I", str(MOD), "-o", str(exe),
                     *(str(MOD / s) for s in SOURCES), str(MOD / "test_trust_host.c")])
            except subprocess.CalledProcessError as exc:
                self.fail(f"build failed:\n{exc.stdout}\n{exc.stderr}")
            r = subprocess.run([str(exe)], capture_output=True, text=True, timeout=60)
        fails = [line for line in r.stdout.splitlines() if line.startswith("FAIL")]
        self.assertEqual(fails, [], r.stdout[-4000:])
        self.assertEqual(r.returncode, 0, r.stdout[-2000:] + r.stderr[-2000:])
        self.assertRegex(r.stdout, r"checks=[1-9][0-9]+ failures=0")


def load_elf(path: Path) -> tuple[list[tuple[int, bytes, int]], dict[str, int]]:
    """PT_LOAD segments and defined symbols of a 32-bit little-endian ELF."""
    data = path.read_bytes()
    phoff, shoff = struct.unpack_from("<II", data, 0x1C)
    phentsize, phnum, shentsize, shnum = struct.unpack_from("<HHHH", data, 0x2A)
    segs = []
    for i in range(phnum):
        p_type, p_offset, p_vaddr, _, p_filesz, p_memsz, _ = struct.unpack_from("<IIIIIII", data, phoff + i * phentsize)
        if p_type == 1:
            segs.append((p_vaddr, data[p_offset:p_offset + p_filesz], p_memsz))
    sections = [struct.unpack_from("<10I", data, shoff + i * shentsize) for i in range(shnum)]
    syms: dict[str, int] = {}
    for sec in sections:
        if sec[1] != 2:                               # SHT_SYMTAB
            continue
        strtab = sections[sec[6]]
        names = data[strtab[4]:strtab[4] + strtab[5]]
        for j in range(sec[5] // sec[9]):
            st_name, st_value, _, _, _, st_shndx = struct.unpack_from("<IIIBBH", data, sec[4] + j * sec[9])
            if st_name and st_shndx:
                syms[names[st_name:names.index(0, st_name)].decode()] = st_value
    return segs, syms


@unittest.skipUnless(shutil.which("arm-linux-gnueabi-gcc"), "needs arm-linux-gnueabi-gcc")
class TrustCameraBuildTest(unittest.TestCase):
    def test_mod_flags(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wifisync-trust-arm-") as tmp:
            obj = Path(tmp) / "wifisync_trust.o"
            run(["arm-linux-gnueabi-gcc", *MOD_FLAGS, "-I", str(MOD), "-c", str(MOD / "wifisync_trust.c"),
                 "-o", str(obj)])
            relocs = run(["arm-linux-gnueabi-readelf", "-rW", str(obj)]).stdout
            undefined = set(run(["arm-linux-gnueabi-nm", "-u", str(obj)]).stdout.split()) - {"U"}
            dis = run(["arm-linux-gnueabi-objdump", "-d", str(obj)]).stdout
        self.assertIsNone(BAD_RELOC.search(relocs), relocs)
        self.assertLessEqual(undefined, CORE_HELPERS, "calls outside the core's helpers")
        self.assertIsNone(re.search(r"\stb[bh]\s", dis), "TBB/TBH jump table")

    def test_checks_freestanding(self) -> None:
        with tempfile.TemporaryDirectory(prefix="wifisync-trust-arm-") as tmp:
            objs = []
            for src in SOURCES:
                obj = Path(tmp) / src.replace(".c", ".o")
                run(["arm-linux-gnueabi-gcc", *CHECK_FLAGS, "-I", str(MOD), "-c", str(MOD / src), "-o", str(obj)])
                objs.append(str(obj))
            elf = Path(tmp) / "trust_checks_arm.elf"
            run(["arm-linux-gnueabi-ld", "--build-id=none", f"-Ttext={BASE:#x}", "-e", "ws_run_trust_checks",
                 *objs, "-o", str(elf)])
            try:
                from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB
                from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_SP
            except ImportError:
                self.skipTest("linked freestanding; unicorn not installed, not run")
            segs, syms = load_elf(elf)
            uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
            for vaddr, blob, memsz in segs:
                base = vaddr & ~0xFFF
                uc.mem_map(base, (memsz + (vaddr & 0xFFF) + 0xFFF) & ~0xFFF)
                uc.mem_write(vaddr, blob)
            uc.mem_map(0x40800000, 0x100000)
            uc.mem_map(STOP, 0x1000)
            uc.reg_write(UC_ARM_REG_SP, 0x408FF000)
            uc.reg_write(UC_ARM_REG_LR, STOP)
            uc.emu_start(syms["ws_run_trust_checks"] | 1, STOP, 0, 200_000_000)
            count, fails = (struct.unpack("<I", uc.mem_read(syms[s], 4))[0]
                            for s in ("g_trust_check_count", "g_trust_check_fail"))
            failed = []
            for i in range(count):
                name_ptr, passed = struct.unpack("<II", uc.mem_read(syms["g_trust_checks"] + i * 8, 8))
                if not passed:
                    failed.append(bytes(uc.mem_read(name_ptr, 64)).split(b"\0", 1)[0].decode())
        self.assertGreater(count, 100)
        self.assertEqual((fails, failed), (0, []))


if __name__ == "__main__":
    unittest.main()
