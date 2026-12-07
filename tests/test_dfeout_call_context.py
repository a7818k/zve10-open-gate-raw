"""E8155 passive ARM/Thumb caller observation and normal-return exclusion."""

import hashlib
import io
import shutil
import struct
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools.research import dfeout_call_context as observer
from tests.test_inject_trace_plugin import _glib_flags, _plugin_include


class CallContextRules(unittest.TestCase):
    def setUp(self):
        # Synthetic ARM BL to offset +8, followed by Thumb BLX r3 at offset +6.
        self.image = bytes.fromhex("000000eb 00bf 9847 00bf 00bf")
        self.base = observer.BASE

    def test_decodes_instruction_and_isa(self):
        self.assertEqual(observer.decode_return(self.image, self.base + 4)[:5],
                         (self.base, self.base + 4, self.base + 8, 0, 4))
        self.assertEqual(observer.decode_return(self.image, self.base + 9)[:5],
                         (self.base + 6, self.base + 9, 3, 1, 2))
        for bad in (self.base - 4, self.base + 6, self.base + 11):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                observer.decode_return(self.image, bad)

    def test_rules_and_discovery(self):
        records = f"snapshot lr={self.base+4:x} R20:{self.base+9:x} R24:{self.base+11:x}\n"
        log = "begin writers=1 calls=0 max_samples=4\n" + records + "end samples=1 limited=0\n"
        returns = observer.discovered_returns(self.image, io.StringIO(log))
        self.assertEqual(returns, [self.base + 4, self.base + 9])
        for incomplete in (records, log.split("end samples")[0], log.replace("limited=0", "limited=1")):
            with self.assertRaises(ValueError):
                observer.discovered_returns(self.image, io.StringIO(incomplete))
        triple = [self.base, 0xFC010000, 42]
        with self.assertRaisesRegex(ValueError, "digest"):
            observer.prepare(self.image, [triple], returns)
        with patch.object(observer, "IMAGE_SHA256", hashlib.sha256(self.image).hexdigest()):
            output = observer.prepare(self.image, [triple, triple], returns, 3)
            self.assertEqual(output[:8], observer.MAGIC)
            self.assertEqual(struct.unpack_from("<3I", output, 8), (1, 2, 3))
            self.assertEqual(output, observer.prepare(self.image, {hex(self.base): [triple[1:]]}, returns, 3))
            with self.assertRaises(ValueError):
                observer.prepare(self.image, [[self.base, 0, 42]], returns)
            with self.assertRaises(ValueError):
                observer.prepare(self.image, [triple], returns, 0)

    def test_active_call_qualifiers(self):
        cc, inc, flags = shutil.which("cc"), _plugin_include(), _glib_flags()
        if not cc or not inc or flags is None:
            self.skipTest("requires cc, glib-2.0 and QEMU_PLUGIN_INCLUDE or A6400_QEMU_DIR")
        with tempfile.TemporaryDirectory() as work:
            exe = Path(work) / "observer-test"
            source = Path(__file__).with_name("dfeout_call_context_harness.c")
            subprocess.run([cc, "-O1", "-Wall", "-I", str(inc), str(source), "-o", str(exe), *flags],
                           check=True, timeout=30)
            rows = subprocess.check_output([str(exe)], text=True, timeout=10).splitlines()
        self.assertEqual(len(rows), 6)
        self.assertEqual([[w for w in row.split() if w[0] in "AL"] for row in rows], [
            [], ["Ac:635c6041:635c6081", "L10:635c6041:635c6081"], ["L10:635c6041:635c6081"], [],
            [], ["Ac:635c6041:635c6081", "L10:635c6041:635c6081"],
        ])
