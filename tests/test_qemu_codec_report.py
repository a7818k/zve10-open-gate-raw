"""Unit tests for tools.research.qemu_codec_report (IMOLA codec-limits report reader)."""
import json
import struct
import tempfile
import unittest
from pathlib import Path

from tools.research import qemu_codec_report as ccr

# ENC_START w2 block captured in a stock E0786 movie run (HD 59.94p 50M, level 4.2).
STOCK_W2 = bytes.fromhex(
    "0101010100000000905f0100030000001e003c00000401642a01000507000001"
    "905f010000c1eb0b06373900048fd003000000000001d20780a903007b010104")


def box(typ, payload):
    return struct.pack('>I4s', 8 + len(payload), typ) + payload


def mp4(video_sizes, audio_sizes):
    def trak(handler, sizes):
        hdlr = box(b'hdlr', b'\0' * 8 + handler + b'\0' * 12)
        stsz = box(b'stsz', b'\0' * 4 + struct.pack('>II', 0, len(sizes)) + struct.pack(f'>{len(sizes)}I', *sizes))
        return box(b'trak', box(b'mdia', hdlr + box(b'minf', box(b'stbl', stsz))))
    return box(b'ftyp', b'XAVC') + box(b'moov', trak(b'vide', video_sizes) + trak(b'soun', audio_sizes))


class DecodeStart(unittest.TestCase):
    def test_stock_block(self):
        p = ccr.decode_start_block(STOCK_W2)
        self.assertEqual((p['M'], p['N'], p['Nd'], p['slices']), (3, 30, 60, 4))
        self.assertEqual((p['profile_idc'], p['level_idc']), (100, 42))
        self.assertEqual((p['target_bps'], p['peak_bps'], p['cpb_bits']), (50_000_000, 59_998_208, 64_000_000))
        self.assertEqual((p['num_units_in_tick'], p['time_scale']), (2002, 240000))

    def test_rate_word(self):
        # BitrateBoost peak word 7/0x2FAE (bionz-x-research BitrateBoost rows) = 99,999,744 bit/s
        self.assertEqual(ccr.decode_rate((0x2FAE << 8) | 7, 6), 99_999_744)

    def test_short(self):
        with self.assertRaises(ValueError):
            ccr.decode_start_block(STOCK_W2[:0x30])

    def test_rate_boundary_vectors(self):
        # Same vectors as the QEMU qtest: scale > 15 is invalid (0), results saturate at 2**32 - 1.
        for word, base, want in ccr.RATE_BOUNDARY_VECTORS:
            self.assertEqual(ccr.decode_rate(word, base), want, hex(word))


class Levels(unittest.TestCase):
    def test_stock_hd60_inside_42(self):
        h = ccr.level_headroom(1920, 1080, 240000 / 4004, 42, 100, 59_998_208, 64_000_000)
        self.assertEqual(h['mb_per_frame'], 8160)
        self.assertLess(h['mbps_load_pct'], 100)
        self.assertEqual(h['max_nal_br'], 75_000_000)

    def test_stock_rows_near_51(self):
        uhd30 = ccr.level_headroom(3840, 2160, 30000 / 1001, 51, 100, 0, 0)
        hd120 = ccr.level_headroom(1920, 1080, 120000 / 1001, 51, 100, 0, 0)
        self.assertAlmostEqual(uhd30['mbps_load_pct'], 98.8, places=1)
        self.assertAlmostEqual(hd120['mbps_load_pct'], 99.5, places=1)

    def test_4k60_over_51(self):
        h = ccr.level_headroom(3840, 2160, 60000 / 1001, 51, 100, 0, 0)
        self.assertGreater(h['mbps_load_pct'], 190)

    def test_nal_factor(self):
        self.assertEqual([ccr.nal_factor(p) for p in (66, 77, 100, 110, 122)], [1200, 1200, 1500, 3600, 4800])

    def test_unknown_level(self):
        self.assertFalse(ccr.level_headroom(1920, 1080, 60, 99, 100, 0, 0)['level_known'])


class ReportAndClip(unittest.TestCase):
    def events(self, frames=90, au=104271):
        start = {'ev': 'enc_start', 'width': 1920, 'height': 1080, 'fps': 59.94, 'M': 3, 'N': 30, 'Nd': 60,
                 'profile_idc': 100, 'level_idc': 42, 'target_bps': 50_000_000, 'peak_bps': 59_998_208,
                 'cpb_bits': 64_000_000, 'mb_per_s': 489111, 'refs': [], 'es_ring_s_at_peak': 13.98}
        idle = dict(start, target_bps=1)
        stop = {'ev': 'enc_stop', 'frames': frames, 'es_bytes': frames * au, 'stream_bps': 5e7,
                'feed_ratio': 0.5, 'virtual_fps': 29.97}
        return [idle, start, stop]

    def test_recordings_skip_idle_starts(self):
        recs = ccr.recordings(self.events())
        self.assertEqual(len(recs), 1)
        self.assertEqual(recs[0]['start']['target_bps'], 50_000_000)
        self.assertEqual(len(ccr.recordings(self.events(), with_frames=False)), 2)

    def test_load_report(self):
        with tempfile.TemporaryDirectory() as d:
            p = Path(d) / 'r.jsonl'
            p.write_text('\n'.join(json.dumps(e) for e in self.events()) + '\n')
            self.assertEqual(len(ccr.load_report(p)), 3)

    def test_clip_follows_bitrate(self):
        rec = ccr.recordings(self.events())[0]
        res = ccr.check_clip(rec, mp4([104265] * 90, [4] * 100))
        self.assertTrue(res['size_follows_bitrate'])
        self.assertEqual(res['video_samples'], 90)

    def test_fixed_size_clip_fails(self):
        rec = ccr.recordings(self.events())[0]
        res = ccr.check_clip(rec, mp4([8168] + [11] * 89, [4] * 100))
        self.assertFalse(res['size_follows_bitrate'])

    def test_check_is_labelled_as_sample_size_table(self):
        rec = ccr.recordings(self.events())[0]
        res = ccr.check_clip(rec, mp4([104265] * 90, [4] * 100))
        self.assertEqual(res['check'], 'stsz_sample_sizes')

    def test_each_clip_is_paired_with_its_own_recording(self):
        ev = self.events() + [dict(self.events()[1], target_bps=100_000_000),
                              dict(self.events()[2], es_bytes=90 * 208542)]
        recs = ccr.recordings(ev)
        self.assertEqual(len(recs), 2)
        res = ccr.check_clips(recs, [('C0001.MP4', mp4([104265] * 90, [4])),
                                     ('C0002.MP4', mp4([208530] * 90, [4]))])
        self.assertEqual([r['path'] for r in res], ['C0001.MP4', 'C0002.MP4'])
        self.assertEqual([r['recording'] for r in res], [0, 1])
        self.assertTrue(all(r['size_follows_bitrate'] for r in res))
        res = ccr.check_clips(recs, [('C0001.MP4', mp4([104265] * 90, [4]))])
        self.assertFalse(res[0]['size_follows_bitrate'])
        self.assertIn('not paired', res[0]['reason'])

    def test_truncated_boxes_do_not_raise(self):
        good = mp4([10] * 3, [4])
        # stsz claims 1000 entries but carries 3
        bad = good.replace(struct.pack('>II', 0, 3), struct.pack('>II', 0, 1000), 1)
        tracks = ccr.mp4_track_sample_bytes(bad)
        self.assertEqual(tracks[0]['samples'], 0)
        self.assertIn('error', tracks[0])
        # 64-bit size header cut off at the end of the file
        self.assertEqual(ccr.mp4_track_sample_bytes(good + struct.pack('>I4s', 1, b'free')),
                         ccr.mp4_track_sample_bytes(good))
        # hdlr box too short for its handler type
        short_hdlr = box(b'moov', box(b'trak', box(b'mdia', box(b'hdlr', b'\0' * 4))))
        self.assertEqual(ccr.mp4_track_sample_bytes(short_hdlr)[0]['handler'], None)

    def test_format_text(self):
        txt = ccr.format_text(ccr.summarize(self.events()))
        self.assertIn('1920x1080', txt)
        self.assertIn('0.500 x declared', txt)


if __name__ == '__main__':
    unittest.main()
