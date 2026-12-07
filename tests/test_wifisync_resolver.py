"""WiFiSync resolver (mods/wifisync/wifisync_resolver.c, stage 0 of the universal mod).

* The host self-test: synthetic ARM ELF images built by mods/wifisync/test_resolver_host.c
  (no firmware byte), every refusal on purpose-made corruptions, /proc/self/maps lines, and
  random corruption, under AddressSanitizer and UBSan when the compiler has them.
* The committed signature table (mods/wifisync/wifisync_resolver_sigs.h): its shape, that
  no word of it can be taken for a library address by tools/research/pack_mod_v2.py, and,
  when the member firmware files are at hand, that it is what they give.
* The resolver against tools/fw_profiles (tools/research/wifisync_resolver_check.py) on the
  firmware sets found through FW_PROFILES_CACHE, WIFISYNC_FIRMWARE_DIRS and
  WIFISYNC_RESOLVER_EXTRA; skipped without them.
"""
from __future__ import annotations

import re
import subprocess
import unittest

from tools.research import wifisync_resolver_check as rc
from tools.research import wifisync_resolver_sigs as sg

LIBRARY_RANGE = (0x04001000, 0x16DBB000)   # tools/native_camera/mlv2/reference_layout_ilce6400.txt


def _header() -> str:
    return sg.HEADER.read_text(encoding="utf-8")


class ResolverHostSelftest(unittest.TestCase):
    def test_selftest(self):
        cc = rc.compiler()
        if not cc:
            self.skipTest("no C compiler")
        exe = rc.build_driver(rc.OUT)
        p = subprocess.run([str(exe), "selftest", "20000"], capture_output=True, text=True, timeout=600)
        self.assertEqual(p.returncode, 0, p.stdout[-4000:] + p.stderr[-4000:])
        self.assertRegex(p.stdout, r"checks=\d{3,} failures=0")
        self.assertNotIn("AddressSanitizer", p.stderr)
        self.assertNotIn("runtime error", p.stderr)


class SignatureTable(unittest.TestCase):
    def test_entries(self):
        # ConPutWriteStill, then the six Fsys entries of family A, then of family B.
        runs = rc.sig_runs()
        names = list(runs)
        self.assertEqual(names, [sg.CONPUT] + sg.FSYS + ["B:" + n for n in sg.FSYS])
        sizes = [int(v) for v in re.findall(r'\{ "[^"]+", (\d+)u,', _header())]
        self.assertEqual(sizes, [304] + rc.FSYS_FAMILY_SIZES[1] + rc.FSYS_FAMILY_SIZES[2])
        self.assertIn("#define RS_SIG_FSYS_B  7u", _header())

    def test_runs_inside_their_function(self):
        text = _header()
        keys = list(rc.sig_runs())
        for i, (name, size, fixed, _, _, _, _) in enumerate(re.findall(
                r'\{ "([^"]+)", (\d+)u, (\d+)u, (0x[0-9a-f]+)u, (0x[0-9a-f]+)u, (\d+)u, (\d+)u \}', text)):
            runs = rc.sig_runs()[keys[i]]
            self.assertEqual(keys[i].removeprefix("B:"), name)
            end = 0
            for off, ln in runs:
                self.assertGreaterEqual(off, end, name)
                self.assertGreater(ln, 0, name)
                end = off + ln
            self.assertLessEqual(end, int(size), name)
            self.assertEqual(sum(ln for _, ln in runs), int(fixed), name)
        self.assertIn(f"#define RS_SIG_RUNS    {sum(len(r) for r in rc.sig_runs().values())}u", text)

    def test_no_word_looks_like_a_library_address(self):
        body = _header().split("static const rs_sig rs_sigs", 1)[1]
        body = re.sub(r'"[^"]*"', "", body)
        values = [int(v, 0) for v in re.findall(r"\b(0x[0-9a-fA-F]+|\d+)u\b", body)]
        self.assertTrue(values)
        self.assertTrue(all(v < 0x10000 for v in values), max(values))
        self.assertTrue(all(not LIBRARY_RANGE[0] <= v < LIBRARY_RANGE[1] for v in values))

    def test_matches_the_firmware_files(self):
        text, report, missing = sg.generate(sg.fw_dirs([]))
        if text is None:
            self.skipTest("member firmware files not at hand: " + ", ".join(missing))
        self.assertEqual(text, _header(), "\n".join(report))


class ResolverAgainstOracle(unittest.TestCase):
    def test_resolver_equals_fw_profiles(self):
        if not rc.firmware_sets()[0]:
            self.skipTest("no firmware set (FW_PROFILES_CACHE, WIFISYNC_FIRMWARE_DIRS)")
        if not rc.compiler():
            self.skipTest("no C compiler")
        res = rc.check_all(fuzz=0, log=lambda *_: None)
        differs = [f"{r['set']}: {r['item']}: {r['detail']}" for r in res["rows"] if r["status"] == "differs"]
        self.assertEqual(differs, [])
        self.assertGreater(sum(1 for r in res["rows"] if r["status"] == "equal"), 0)
        self.assertIn("file", res["forms"])
        self.assertIn("relocated", res["forms"])


if __name__ == "__main__":
    unittest.main()
