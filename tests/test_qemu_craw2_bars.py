"""cRAW2 (Sony ARW 2.3, Compression=32767) colour bars written by the QEMU model.

The decoder below is written from the published format (LibRaw
``sony_arw2_load_raw``), not from the model: a 16-byte block holds 16 pixels of
one colour (11-bit max/min, their 4-bit positions, 14 7-bit deltas), a 32-pixel
span of a row is two blocks (even columns, then odd ones), and a code ``p``
decodes to ``curve[p << 1]`` of the SubIFD 0x7010 tone curve (dcraw keeps that
value >> 2).  The curve values
are the ones the ILCE-7RM4A 1.13 and ILCE-6400 2.00 firmware write (E0822).
"""
from __future__ import annotations

import unittest

from tests.test_qemu_media import qtest_machine, temporary_media
from tests.test_qemu_emmc import NATIVE_AVAILABLE

TONE_CURVE_0x7010 = (8000, 10400, 12900, 14100)
BLACK, WHITE = 512, 16380


def sony_curve(tag=TONE_CURVE_0x7010):
    knee = [0] + [(v >> 2) & 0xFFF for v in tag] + [4095]
    curve = list(range(0x4001))
    for i in range(5):
        for j in range(knee[i] + 1, knee[i + 1] + 1):
            curve[j] = curve[j - 1] + (1 << i)
    return curve


def decode_craw2_row(data: bytes, width: int, curve) -> list[int]:
    out = [0] * width
    col = 0
    for blk in range(0, width, 16):
        bits = int.from_bytes(data[blk:blk + 16], 'little')
        mx, mn = bits & 0x7FF, (bits >> 11) & 0x7FF
        imax, imin = (bits >> 22) & 0xF, (bits >> 26) & 0xF
        sh = 0
        while sh < 4 and (0x80 << sh) <= mx - mn:
            sh += 1
        pos = 30
        for i in range(16):
            if i == imax:
                p = mx
            elif i == imin:
                p = mn
            else:
                p = min(0x7FF, (((bits >> pos) & 0x7F) << sh) + mn)
                pos += 7
            out[col] = curve[p << 1]
            col += 2
        col -= 1 if col & 1 else 31
    return out


def read_block(io, pa: int, length: int, chunk: int = 512) -> bytes:
    return b''.join(io.read_memory(pa + o, min(chunk, length - o)) for o in range(0, length, chunk))


class Craw2DecoderSelfTest(unittest.TestCase):
    def test_curve_matches_the_tag(self):
        curve = sony_curve()
        self.assertEqual(curve[2000], 2000)
        self.assertEqual(curve[2600], 2000 + 600 * 2)
        self.assertEqual(curve[4094], 2000 + 1200 + 2500 + 2400 + 569 * 16)


@unittest.skipUnless(NATIVE_AVAILABLE, 'QEMU build not available')
class QemuCraw2BarsTests(unittest.TestCase):
    def test_compress_raw_writes_decodable_rggb_bars(self):
        curve = sony_curve()
        width = 6000
        with temporary_media() as root:
            with qtest_machine(root, 'sony-a6400,liveview-source=bars,still-capture=on') as (io, _):
                craw_pa = 0x1A000000
                io.write(0xF3031180, craw_pa)
                io.write(0xF3030110, 0x00060000)
                io.write(0xF303000C, 1)
                self.assertEqual(io.read(0xF30313F0), 24_000_000)
                row0 = decode_craw2_row(read_block(io, craw_pa, width), width & ~31, curve)
                row1 = decode_craw2_row(read_block(io, craw_pa + width, width), width & ~31, curve)
        # The model's bar level: 12116, the highest decoded level at or below 75 % of
        # BLACK..WHITE whose code is a multiple of 16 codes above black's, so that
        # blocks spanning a bar edge are exact.  Every pixel is BLACK or BAR.
        bar_level = 12116
        self.assertEqual(set(row0) | set(row1), {BLACK, bar_level})
        # Eight bars: white, yellow, cyan, green, magenta, red, blue, black (R, G, B).
        expect = [(1, 1, 1), (1, 1, 0), (0, 1, 1), (0, 1, 0), (1, 0, 1), (1, 0, 0), (0, 0, 1), (0, 0, 0)]
        span = width & ~31
        for bar, (r, g, b) in enumerate(expect):
            for x in range(0, span, 2):
                if x * 8 // width != bar or (x + 1) * 8 // width != bar:
                    continue
                got = {'R': row0[x], 'G': row0[x + 1], 'G2': row1[x], 'B': row1[x + 1]}
                want = {'R': r, 'G': g, 'G2': g, 'B': b}
                for name, on in want.items():
                    if got[name] != (bar_level if on else BLACK):
                        self.fail(f'bar {bar} x={x} {name}: {got[name]}')

FE_AIF0 = 0xF3002000                  # FE AIF of FE unit 0 (frame-sync, 6 channels)
W7, H7, BUF7 = 9600, 6376, 0x8EC00000  # ILCE-7RM4A 1.13 RAW buffer and geometry (E0822)


def arm(io, ch, base, lb, skip, lines):
    cb = FE_AIF0 + 0x200 + 0x80 * ch
    io.write(cb + 0x00, 0)
    io.write(cb + 0x20, base)
    io.write(cb + 0x24, lb)
    io.write(cb + 0x28, skip)
    io.write(cb + 0x2C, lines - 1)
    io.write(cb + 0x00, 0x3)


def frame(io, qmp):
    """Pulse the frame input of the frame-sync AIFs (CamPig's end of frame)."""
    for e in qmp.request('qom-list', {'path': '/machine/unattached'}):
        if e['type'] != 'child<cxd90045-aif>':
            continue
        path = '/machine/unattached/' + e['name']
        if qmp.request('qom-get', {'path': path, 'property': 'frame-sync'}):
            io.command(f'set_irq_in {path} frame 0 1')
            io.command(f'set_irq_in {path} frame 0 0')


@unittest.skipUnless(NATIVE_AVAILABLE, 'QEMU build not available')
class QemuFeAifCraw2StillTests(unittest.TestCase):
    """The FE AIF still channels the ILCE-7RM4A 1.13 firmware arms on its RAW buffer."""

    def test_all_channels_fill_one_craw2_frame_by_address(self):
        curve = sony_curve()
        with temporary_media() as root:
            with qtest_machine(root, 'sony-a6400,liveview-source=bars,still-capture=on') as (io, qmp):
                # Event 1: every-5th-row channel (ends 32 B into the next row), then
                # the two halves that define the 9600 x 6376 frame.  Its last line
                # would run 32 B past the frame: those bytes must stay untouched.
                guard = BUF7 + W7 * H7
                io.write_memory(guard, b'\x5a' * 64)
                arm(io, 0, BUF7 + 0x1260, 4928, 43072, 1276)
                arm(io, 3, BUF7, 4864, 4736, H7)
                arm(io, 4, BUF7 + 0x12A0, 4832, 4768, H7)
                frame(io, qmp)
                row0 = read_block(io, BUF7, W7)
                row1 = read_block(io, BUF7 + W7, W7)
                for y in (2, 5, 6, 3001, H7 - 1):
                    with self.subTest(row=y):
                        self.assertEqual(read_block(io, BUF7 + y * W7, W7), row1 if y & 1 else row0)
                self.assertEqual(io.read_memory(guard, 64), b'\x5a' * 64)
                dec0 = decode_craw2_row(row0, W7, curve)
                dec1 = decode_craw2_row(row1, W7, curve)
                self.assertEqual(set(dec0) | set(dec1), {BLACK, 12116})
                # white bar: R and G2 set; black bar: all at BLACK
                self.assertEqual((dec0[100], dec0[101], dec1[100], dec1[101]), (12116,) * 4)
                x = W7 - 100
                self.assertEqual((dec0[x], dec0[x + 1], dec1[x], dec1[x + 1]), (BLACK,) * 4)

                # Event 2: the every-5th-row channel alone rewrites the last 32 B of
                # row 5 and the first 32 B of row 6 from the same image.
                io.write_memory(BUF7 + 5 * W7 + W7 - 32, b'\xee' * 64)
                arm(io, 0, BUF7 + 0x1260, 4928, 43072, 1276)
                frame(io, qmp)
                self.assertEqual(io.read_memory(BUF7 + 5 * W7 + W7 - 32, 32), row1[-32:])
                self.assertEqual(io.read_memory(BUF7 + 6 * W7, 32), row0[:32])

                # Event 2b: a short channel that starts deep in the frame (row 4000,
                # past its first MiB) is filled from the same image.
                io.write_memory(BUF7 + 4000 * W7, b'\xee' * 64)
                io.write_memory(BUF7 + 4001 * W7 + W7 - 64, b'\xee' * 64)
                arm(io, 1, BUF7 + 4000 * W7, W7, 0, 2)
                frame(io, qmp)
                self.assertEqual(read_block(io, BUF7 + 4000 * W7, W7), row0)
                self.assertEqual(read_block(io, BUF7 + 4001 * W7, W7), row1)

                # Event 3: on a new buffer the every-5th-row channel comes first in
                # channel order; the half that defines the frame is armed in the
                # same event, and the other half is not armed.
                buf = 0x8B000000
                arm(io, 0, buf + 0x1260, 4928, 43072, 1276)
                arm(io, 3, buf, 4864, 4736, H7)
                frame(io, qmp)
                self.assertEqual(read_block(io, buf + 5 * W7, W7), row1)
                self.assertEqual(read_block(io, buf + 10 * W7, W7), row0)


    def test_ilce6400_channels_and_frame_choice(self):
        """ILCE-6400 2.00 still channels on 0x96000000 (E0822), without the whole-frame one.

        The three stripes (4024 lines, pitch 6048) define the 6048 x 4024 frame; the
        every-3rd-row channel (pitch 18144) cannot.  An every-2nd-row channel at the
        buffer base (pitch 12096, 2012 lines; not a firmware channel) could, but has
        fewer lines and must not set the width.
        """
        curve = sony_curve()
        w, h, buf = 6048, 4024, 0x96000000
        with temporary_media() as root:
            with qtest_machine(root, 'sony-a6400,liveview-source=bars,still-capture=on') as (io, qmp):
                arm(io, 0, buf, w, 2 * w, 1342)
                arm(io, 1, buf + 0x1060, 1856, 4192, h)
                arm(io, 2, buf + 0x800, 2272, 3776, h)
                arm(io, 3, buf, 2208, 3840, h)
                arm(io, 4, buf, w, w, 2012)
                frame(io, qmp)
                row0 = read_block(io, buf, w)
                row1 = read_block(io, buf + w, w)
                for y in (2, 3, 1001, h - 1):
                    with self.subTest(row=y):
                        self.assertEqual(read_block(io, buf + y * w, w), row1 if y & 1 else row0)
                dec0 = decode_craw2_row(row0, w, curve)
                dec1 = decode_craw2_row(row1, w, curve)
                self.assertEqual(set(dec0) | set(dec1), {BLACK, 12116})
                # yellow bar: R, G, G2 set, B black
                x = (w // 8 + 100) & ~1
                self.assertEqual((dec0[x], dec0[x + 1], dec1[x], dec1[x + 1]), (12116, 12116, 12116, BLACK))

                # A newer frame at another 1 MiB base inside an older, larger frame
                # replaces it: rows of the new frame follow its own origin and width.
                old = 0x88000000
                arm(io, 3, old, 4864, 4736, H7)
                frame(io, qmp)
                new = old + 0x100000
                arm(io, 2, new, w, 0, h)
                frame(io, qmp)
                self.assertEqual(read_block(io, new + w, w), row1)
                self.assertEqual(read_block(io, new + 2 * w, w), row0)


if __name__ == '__main__':
    unittest.main()
