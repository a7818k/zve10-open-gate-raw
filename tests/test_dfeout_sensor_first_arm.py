"""First observed formatter arm in the retained E8148 stock boot."""

import hashlib
import unittest

from tests.test_dfeout_full_system_sensor import CAPTURE, capture_state, decoded_rows


class FirstSensorArm(unittest.TestCase):
    def test_initial_sensor_program_and_first_start(self):
        trace = CAPTURE / "trace.txt"
        if not trace.is_file():
            self.skipTest("The retained E8148 runrx full-system trace is required")
        raw = trace.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(),
                         "1a9cb05fc23eb2299b1e9063cbe1bcf38b3e2a2438e63ec94aad1743e4d25bab")
        lines = raw.decode().splitlines()
        arms = [i for i, line in enumerate(lines) if line.endswith("addr=fc0ad610 val=1")]
        first, second = arms[:2]
        before, configured = capture_state(lines[:first])
        self.assertEqual([(row, len(stores)) for row, _, _, stores in configured], [(4, 33), (4, 33)])
        self.assertTrue(all(last_start is None for _, last_start, _, _ in before))

        payloads = [data for _, _, data, _ in before]
        self.assertEqual(list(map(len, payloads)), [37, 37, 25, 169, 251, 45, 124, 7, 7, 251, 45, 124])
        self.assertEqual(hashlib.sha256(b"".join(payloads)).hexdigest(),
                         "9d94ee74d7857399a17e852365bc837e00c3846d6db7413e0ef58b54f30bc308")
        rows = [decoded_rows(p) for p in payloads]
        self.assertEqual(list(map(len, rows)), [6, 6, 4, 63, 110, 14, 48, 1, 1, 110, 14, 48])
        self.assertEqual(rows[0], [(0xD4, 0xCA), (0xD8, 0x30), (0x954, 1),
                                   (0xD8, 0), (0x954, 0), (0xD4, 0xFA)])
        self.assertEqual(rows[1], rows[0])
        self.assertEqual(rows[2], [(0x94F, 0), (0x936, 0), (0, 0x2C), (0xB3, 0x90)])
        self.assertEqual(rows[7:9], [[(0xB3, 0x80)], [(0xB3, 0x90)]])

        pulse = [(0xFC088E00, 2), (0xFC088E08, 1), (0xFC088E08, 0), (0xFC088E08, 1)]
        clear = [(0xFC088F04, 1)]
        frame_sync = [(0xFC088E00, 0)]
        # A clear can occur after the next payload has entered the slot buffer.
        self.assertEqual([controls for _, _, _, controls in before],
                         [pulse + clear] * 4 + [pulse, clear + pulse + clear, frame_sync,
                                               pulse + clear, pulse, pulse + clear,
                                               pulse + clear, frame_sync])
        first_byte = next(i for i, line in enumerate(lines) if "pc=6378b562 addr=fc088340 " in line)
        clear_store = "pc=6378b5f6 addr=fc088f04 val=1"
        self.assertEqual(sum(line.endswith(clear_store) for line in lines[:first_byte]), 1)
        self.assertEqual(sum(line.endswith(clear_store) for line in lines[first_byte:first]), 9)

        self.assertIn("native_start   n=1 r0=641e395c r1=00000001", lines[first - 1])
        self.assertEqual([line.split("cpu=")[1] for line in lines[first:first + 3]], [
            "2 STORE pc=637861b0 addr=fc0ad610 val=1",
            "2 STORE pc=63783994 addr=fc0a1310 val=1",
            "2 STORE pc=637846b4 addr=fc0a1210 val=1",
        ])
        self.assertEqual([line.split(" STORE ")[1] for line in lines[:first]
                          if "addr=fc0a1210 " in line or "addr=fc0a1310 " in line],
                         ["pc=637846b4 addr=fc0a1210 val=0"])
        after, _ = capture_state(lines[first:second])
        self.assertEqual([len(data) for _, _, data, _ in after], [251, 45, 124])
        self.assertTrue(all(last_start is not None and time > last_start for time, last_start, _, _ in after))
        self.assertEqual(hashlib.sha256(after[0][2] + after[1][2]).hexdigest(),
                         "8cb03cd6c493f54281adad75931ad33341e97ab840b35cca1d9d696b281bd1f7")
        self.assertEqual(hashlib.sha256(after[2][2]).hexdigest(),
                         "27bc1e72de38f274111b9dc93c4caae92fec1488a349ba496632234f990e7f8c")
