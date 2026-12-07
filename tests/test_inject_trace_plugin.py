"""Host-side tests for the QEMU TCG plugin emulators/qemu-a6400/tools/inject_trace.c.

The plugin source is compiled together with tests/inject_trace_harness.c, which provides the QEMU
plugin API functions it calls. The harness loads a watch file through qemu_plugin_install() and
feeds one translation block to the plugin's tb_trans callback, so these tests cover:

* the `L <lib off> <first 4 insn bytes>` guard: a library watch or SET is attached only when the
  translated instruction bytes equal the 4 bytes on the line;
* the watch-file grammar: a malformed line is reported and the plugin refuses to load.

Needs a C compiler, glib-2.0 (pkg-config) and the QEMU plugin header ``qemu-plugin.h``: set
``QEMU_PLUGIN_INCLUDE`` to its directory, or ``A6400_QEMU_DIR`` to a QEMU tree whose
``build/qemu-bundle/usr/local/include`` holds it. Skipped otherwise.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path

from project_paths import PROJECT_ROOT

PLUGIN_SRC = PROJECT_ROOT / "emulators/qemu-a6400/tools/inject_trace.c"
HARNESS_SRC = PROJECT_ROOT / "tests/inject_trace_harness.c"
LIB_BASE = 0x40000000
GATE_B_OFF = 0x272570
GATE_B_BYTES = "2de9f041"  # any 4 bytes; the harness serves them as the translated instruction


def _plugin_include() -> Path | None:
    cands = []
    if os.environ.get("QEMU_PLUGIN_INCLUDE"):
        cands.append(Path(os.environ["QEMU_PLUGIN_INCLUDE"]))
    if os.environ.get("A6400_QEMU_DIR"):
        q = Path(os.environ["A6400_QEMU_DIR"])
        cands += [q / "build/qemu-bundle/usr/local/include", q / "qemu-bundle/usr/local/include",
                  q / "include/plugins"]
    for c in cands:
        if (c / "qemu-plugin.h").is_file():
            return c
    return None


def _glib_flags() -> list[str] | None:
    pkg_config = shutil.which("pkg-config")
    if not pkg_config:
        return None
    try:
        r = subprocess.run([pkg_config, "--cflags", "--libs", "glib-2.0"], capture_output=True, text=True)
    except OSError:
        # e.g. a pkg-config wrapper that Windows cannot start directly
        return None
    return r.stdout.split() if r.returncode == 0 else None


class TestInjectTracePlugin(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cc = shutil.which("cc") or shutil.which("gcc")
        inc = _plugin_include()
        glib = _glib_flags() if cc and inc is not None else None
        if not cc or inc is None or glib is None:
            raise unittest.SkipTest("needs cc, glib-2.0 and qemu-plugin.h (QEMU_PLUGIN_INCLUDE or A6400_QEMU_DIR)")
        cls.tmp = tempfile.TemporaryDirectory()
        cls.dir = Path(cls.tmp.name)
        cls.exe = cls.dir / "inject_trace_harness"
        r = subprocess.run(
            [cc, "-O1", "-Wall", "-I", str(inc), str(HARNESS_SRC), str(PLUGIN_SRC), "-o", str(cls.exe), *glib],
            capture_output=True, text=True,
        )
        if r.returncode != 0:
            raise AssertionError("harness build failed:\n" + r.stderr)
        (cls.dir / "base.txt").write_text(f"{LIB_BASE:x}\n")

    @classmethod
    def tearDownClass(cls) -> None:
        cls.tmp.cleanup()

    def _run(self, watch: str, *insns: str, base: bool = True) -> tuple[int | None, int | None, str, str]:
        wf = self.dir / "watch.txt"
        lf = self.dir / "trace.txt"
        wf.write_text(watch)
        if lf.exists():
            lf.unlink()
        r = subprocess.run(
            [str(self.exe), str(wf), str(lf), str(self.dir / "base.txt") if base else "-", *insns],
            capture_output=True, text=True, timeout=30,
        )
        if r.returncode < 0:
            self.fail(f"harness crashed with signal {-r.returncode} on:\n{watch}")
        install = exec_cbs = None
        for line in r.stdout.splitlines():
            if line.startswith("install="):
                install = int(line.split("=")[1])
            elif line.startswith("exec_cbs="):
                exec_cbs = int(line.split("=")[1])
        log = lf.read_text() if lf.exists() else ""
        return install, exec_cbs, log, r.stderr

    # ---- the L-line instruction guard ----
    def test_lib_watch_binds_when_bytes_match(self) -> None:
        va = LIB_BASE + GATE_B_OFF
        for line in (f"L {GATE_B_OFF:x} {GATE_B_BYTES} gateB_in r0 4\n",
                     f"L {GATE_B_OFF:x} {GATE_B_BYTES} SET g3b m:sp+10=a000500 max:1\n"):
            with self.subTest(line=line):
                install, n, log, _ = self._run(line, f"{va:x}:{GATE_B_BYTES}")
                self.assertEqual((install, n), (0, 1), log)
                self.assertNotIn("mismatch", log)

    def test_lib_watch_refused_when_bytes_differ(self) -> None:
        va = LIB_BASE + GATE_B_OFF
        for line in (f"L {GATE_B_OFF:x} {GATE_B_BYTES} gateB_in r0 4\n",
                     f"L {GATE_B_OFF:x} {GATE_B_BYTES} SET g3b m:sp+10=a000500 max:1\n"):
            with self.subTest(line=line):
                install, n, log, _ = self._run(line, f"{va:x}:00bf00bf")
                self.assertEqual((install, n), (0, 0), "a SET or watch was attached to the wrong instruction")
                self.assertIn("want mismatch", log)

    def test_lib_watch_checks_bytes_across_two_thumb16_insns(self) -> None:
        va = LIB_BASE + GATE_B_OFF
        line = f"L {GATE_B_OFF:x} {GATE_B_BYTES} gateB_in r0 4\n"
        install, n, log, _ = self._run(line, f"{va:x}:2de9", f"{va + 2:x}:f041")
        self.assertEqual((install, n), (0, 1), log)
        install, n, log, _ = self._run(line, f"{va:x}:2de9", f"{va + 2:x}:0000")
        self.assertEqual((install, n), (0, 0), log)
        self.assertIn("want mismatch", log)

    def test_absolute_watch_is_unchanged(self) -> None:
        install, n, log, _ = self._run("639c838c enc_start r4 8\n", "639c838c:00bf00bf")
        self.assertEqual((install, n), (0, 1), log)

    # ---- watch-file grammar ----
    def test_valid_file_loads(self) -> None:
        watch = (
            "# comment\n\n"
            "639c838c enc_start r4 8\n"
            "639c838c enc_start2 sp 16 10 100\n"
            "639c838c nodump - 0\n"
            "639c8390 SET s1 r0=1 if:r1=2 m:r2+8=deadbeef m16:sp+4=1234 m:@642fe7b8=0 max:3\n"
            f"L {GATE_B_OFF:x} {GATE_B_BYTES} SET g3b m:sp+10=a000500 max:1\n"
            "WSTORE 642fe7b8 642fe7bc 63800000 63900000\n"
        )
        install, _, log, err = self._run(watch)
        self.assertEqual(install, 0, err + log)
        self.assertIn("watches=5", log)

    def test_malformed_lines_refuse_to_load(self) -> None:
        bad = (
            "639c8390 SET s1 if:q1=5",  # register name
            "639c8390 SET s1 if:r1",  # no value
            "639c8390 SET s1 r99=1",  # register index out of range
            "639c8390 SET s1 r1=",  # empty value
            "639c8390 SET s1 r1=xyz",  # not hex
            "639c8390 SET s1 m:r3",  # no '=' (dereferenced before)
            "639c8390 SET s1 m:r3+4",  # no '='
            "639c8390 SET s1 m:@=5",  # no address
            "639c8390 SET s1 m16:r2=12345",  # 16-bit value too wide
            "639c8390 SET s1 bogus",  # unknown operation
            "639c8390 SET s1",  # no operation
            "639c8390 SET s1 " + " ".join(["r0=1"] * 13),  # more than MAXOPS
            "639c838c w1 r20 4",  # dump register out of range
            "639c838c w1 x1 4",  # dump register name
            "639c838c w1 r1 100000",  # dump length unbounded
            "639c838c w1 r1 -1",  # negative dump length
            "639c838c w1 r1 4 zz",  # offset not hex
            "639c838c w1",  # too short
            "zz w1 r1 4",  # address not hex
            "L 272570 2de9 gateB_in r0 4",  # fewer than 4 instruction bytes
            "L 272570 2de9f0zz gateB_in r0 4",  # instruction bytes not hex
            "L 272570",  # nothing after the offset
        )
        for line in bad:
            with self.subTest(line=line):
                install, _, log, err = self._run("639c838c ok r0 0\n" + line + "\n")
                self.assertNotEqual(install, 0, f"loaded a malformed line: {line!r}")
                self.assertIn("line 2", err)


if __name__ == "__main__":
    unittest.main()
