"""E8147. Match stock IIF controller, input selection and raster programming."""

import hashlib
import re
import struct
import unittest

from unicorn import UC_MEM_WRITE

from project_paths import PROJECT_ROOT
from tests import test_dfeout_iif_linked_handoff as handoff

CAPTURE = PROJECT_ROOT / "artifacts/analysis/dfeout-qemu-8143/runiif"
CONTROLLER = 0x640BCAB8
CHILD = CONTROLLER + 0x10C0
CONFIG = "ac99f414e10aa3bca831ab58bb5201d900a31b119321e80b910a71d3027d436c"
# Mode, H/V counts, stack option words, number and digest of observed IIF stores.
PROGRAMS = (
    (0, 840, 1430, (0, 0, 0, 1, 0, 1, 1, 0), 14,
     "087c3b6883b744422f5730ae70e11cafbd7d05cf289627920c62617d389cd5d1"),
    (0, 619, 1940, (1, 0x61, 0x11, 1, 0, 1, 1, 0), 13,
     "13ec5f427bd17316e921b6d920d942f1e469df45eecc2dbd95ada04064ed4ccb"),
    (1, 619, 1940, (1, 0x61, 0x11, 1, 0, 0, 0, 0), 13,
     "5dd70cdbd11b2a78cdd33ce23324bf38870f201ee291d391f57ae00f42f5dc64"),
    (1, 840, 1430, (0, 0, 0, 1, 0, 0, 0, 0), 12,
     "90f33b5970b8c14c04235c35d1a87deab69263fc9effc2c808fd0a27ade1b9ea"),
)


def store_digest(writes):
    return hashlib.sha256(b"".join(struct.pack("<III", *item) for item in writes)).hexdigest()


class StockPreviewIif(unittest.TestCase):
    def test_native_programming(self):
        handoff.IifLinkedHandoff.setUpClass()
        guest = handoff.IifLinkedHandoff()
        guest.setUp()
        guest.acknowledge()

        def writes():
            return [(pc, addr, value) for pc, kind, addr, width, value in guest.run_guest.io
                    if kind == UC_MEM_WRITE and width == 4 and 0xF3120000 <= addr < 0xF3124000]

        # The controller reads these five fields of the observed configuration.
        guest.put(guest.buf + 4, 3, 5, 3)
        guest.put(guest.buf + 0x30, 2, 0x48)
        guest.call(0x6375B6D8, CONTROLLER, guest.buf, 0x638A7549, 0x6B28)
        self.assertEqual((len(writes()), store_digest(writes())), (25, CONFIG))
        for mode, width, height, options, count, expected in PROGRAMS:
            with self.subTest(mode=mode, dimensions=(width, height)):
                if mode == 1:
                    # Both captured active objects have counts 0,1. The native
                    # field setter reproduces the observed bit-16 phase at entry.
                    guest.put(CHILD + 0x24, 0, 1)
                    guest.call(0x63CC3B92, 0xF3120000, 1)
                guest.put(0x201F00, *options, guest.other, guest.other + 0x40)
                self.assertEqual(guest.call(0x6375BCC8, CHILD, mode, width, height), 0)
                rows = writes()
                self.assertEqual((len(rows), store_digest(rows)), (count, expected))
                fields = {address: value for _, address, value in rows}
                self.assertEqual(fields[0xF3120038], 0x10101 if mode else 0x100)
                self.assertEqual(fields[0xF3120220], ((width - 1) << 16) | (height - 1))

    def test_observed_write_sections(self):
        path = CAPTURE / "trace.txt"
        if not path.is_file():
            self.skipTest("local packaged-QEMU IIF trace required")
        data = path.read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(),
                         "a99bf49616004f74959f0a26641c550b42bafe8fb234f3dffb789f9f4763f502")
        trace = data.decode("ascii").splitlines()
        store = re.compile(r"STORE pc=(\w+) addr=(\w+) val=(\w+)")
        windows = [("iifcontroller", "935554.926720", 25, CONFIG)]
        for stamp, program in zip(("935555.893160", "935569.229062", "935571.893202",
                                   "935625.734680"), PROGRAMS, strict=True):
            windows.append(("iifgeom", stamp, program[-2], program[-1]))
        for label, stamp, count, expected in windows:
            start, = (i for i, line in enumerate(trace) if f"t={stamp} " in line and f" {label} " in line)
            rows = []
            for line in trace[start + 1:]:
                match = store.search(line)
                if match:
                    rows.append(tuple(int(v, 16) for v in match.groups()))
                if len(rows) == count:
                    break
            self.assertEqual(store_digest(rows), expected)
