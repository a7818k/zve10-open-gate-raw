"""Unit tests for the QEMU WBI media flow runner and clip/SDHC validators."""
from __future__ import annotations

import io
from pathlib import Path
import shutil
import struct
import tempfile
import unittest

try:
    from PIL import Image
    PIL_AVAILABLE = True
except ImportError:
    PIL_AVAILABLE = False

from tools.research.qemu_media import (
    build_sony_exif_app1,
    create_sdhc_fat32_image,
    encode_firmware_compliant_jpeg,
)
from tools.research.qemu_wbi_media_flows import (
    _mbr_part1_offset,
    build_high_contrast_jpeg,
    build_wbi_env,
    count_nonblack_pixels,
    export_sd_tree,
    run_format_flow,
    validate_avchd_mts,
    validate_mp4_clip,
    verify_format_result,
)


def _mp4_box(box_type: bytes, body: bytes) -> bytes:
    return struct.pack('>I4s', 8 + len(body), box_type) + body


def _jpeg_markers(data: bytes) -> list[tuple[int, bytes]]:
    if data[:2] != b'\xff\xd8':
        raise AssertionError('Missing JPEG SOI')
    markers: list[tuple[int, bytes]] = []
    pos = 2
    while pos + 4 <= len(data) and data[pos] == 0xFF:
        marker = data[pos + 1]
        if marker == 0xDA:  # SOS
            break
        length = struct.unpack_from('>H', data, pos + 2)[0]
        markers.append((marker, data[pos + 4 : pos + 2 + length]))
        pos += 2 + length
    return markers


class QemuWbiMediaFlowUnitTests(unittest.TestCase):
    def test_extra_env_cannot_reopen_force_probes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            env = build_wbi_env(
                run_dir=root / 'run', sd_image=root / 'sd.img', sd_sha256='0' * 64,
                qmp_sock=root / 'qmp.sock', ser_sock=root / 'ser.sock', data_dir=root,
                extra_env={'GATE_FORCE_PROBE': '1', 'ENTRY_FORCE_PROBE': '1',
                           'CODEC_LIMITS': '1', 'CODEC_REPORT': str(root / 'r.jsonl')},
            )
        self.assertNotIn('GATE_FORCE_PROBE', env)
        self.assertNotIn('ENTRY_FORCE_PROBE', env)
        self.assertEqual(env['CODEC_LIMITS'], '1')
        self.assertEqual(env['MOVIE_CODEC_HLE'], '1')

    def test_build_wbi_env_sets_f01_contracts_without_force_probes(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            captured_dir = root / 'captured'
            captured_dir.mkdir()
            (captured_dir / 'boot-manifest.json').write_text('{}', encoding='utf-8')
            env = build_wbi_env(
                run_dir=root / 'run-cap',
                sd_image=root / 'sd.img',
                sd_sha256='0' * 64,
                qmp_sock=root / 'qmp.sock',
                ser_sock=root / 'ser.sock',
                ulogio=root / 'ulogio.bin',
                data_dir=captured_dir,
                idt_cam=root / 'custom-idt.bin',
            )
            for key in (
                'STILL_CAPTURE',
                'ZMA1_STARTUP',
                'ZMA1_JPEG_FILL',
                'ZMA1_JPEG_DECODE',
                'MOVIE_CODEC_HLE',
                'SUBMICRO_LENS_POWER',
                'SD_UHS_U3',
                'LIVEVIEW_SOURCE',
                'REAR_CONTROLS',
                'SHUTTER_EDGE_IRQ',
                'PERIPHERALS',
                'CLKRST_MODEL',
                'AUDIO_IO',
                'P2S_CH1',
                'PL330_DMA',
            ):
                self.assertIn(key, env)
            self.assertEqual(env['HDMI_PLUGGED'], '0')
            self.assertEqual(env['NFC_RFDET_IDLE'], '1')
            self.assertEqual(env['EMOUNT_LENS'], 'none')
            self.assertEqual(env['A6400_QEMU_DATA_DIR'], str(captured_dir.resolve()))
            self.assertNotIn('A6400_PACKAGED_DATA_DIR', env)
            self.assertEqual(env['IDT_CAM'], str(root / 'custom-idt.bin'))
            self.assertNotIn('GATE_FORCE_PROBE', env)
            self.assertNotIn('ENTRY_FORCE_PROBE', env)

            packaged_dir = root / 'packaged'
            packaged_dir.mkdir()
            (packaged_dir / 'manifest.json').write_text('{}', encoding='utf-8')
            (packaged_dir / 'idt_cam.bin').write_bytes(b'idt')
            pkg_env = build_wbi_env(
                run_dir=root / 'run-pkg',
                sd_image=root / 'sd.img',
                sd_sha256='0' * 64,
                qmp_sock=root / 'qmp.sock',
                ser_sock=root / 'ser.sock',
                data_dir=packaged_dir,
            )
            self.assertEqual(pkg_env['A6400_PACKAGED_DATA_DIR'], str(packaged_dir.resolve()))
            self.assertNotIn('A6400_QEMU_DATA_DIR', pkg_env)
            self.assertEqual(pkg_env['IDT_CAM'], str(packaged_dir.resolve() / 'idt_cam.bin'))

            # Ambient IDT_CAM must not leak when the resolved data_dir has no idt_cam.bin
            import os
            no_idt_dir = root / 'no-idt'
            no_idt_dir.mkdir()
            (no_idt_dir / 'manifest.json').write_text('{}', encoding='utf-8')
            old_idt = os.environ.get('IDT_CAM')
            os.environ['IDT_CAM'] = '/tmp/stale-idt.bin'
            try:
                clean_env = build_wbi_env(
                    run_dir=root / 'run-clean',
                    sd_image=root / 'sd.img',
                    sd_sha256='0' * 64,
                    qmp_sock=root / 'qmp.sock',
                    ser_sock=root / 'ser.sock',
                    data_dir=no_idt_dir,
                )
            finally:
                if old_idt is None:
                    os.environ.pop('IDT_CAM', None)
                else:
                    os.environ['IDT_CAM'] = old_idt
            self.assertNotIn('IDT_CAM', clean_env)

    @unittest.skipUnless(PIL_AVAILABLE, 'Pillow not installed in this Python interpreter')
    def test_build_high_contrast_jpeg_emits_dcf_exif_sof0_422_annex_k(self):
        jpg = build_high_contrast_jpeg(640, 480)
        markers = _jpeg_markers(jpg)
        codes = [m for m, _ in markers]
        # DCF 2.0: APP1 Exif immediately follows SOI; no JFIF APP0, no progressive SOF2.
        self.assertEqual(codes[0], 0xE1)
        self.assertNotIn(0xE0, codes)
        self.assertNotIn(0xC2, codes)
        self.assertTrue(markers[0][1].startswith(b'Exif\x00\x00'))
        # Baseline SOF0 with YCbCr 4:2:2 (Y H1V1=0x21, Cb/Cr 0x11)
        sof0_payloads = [body for m, body in markers if m == 0xC0]
        self.assertEqual(len(sof0_payloads), 1)
        sof0 = sof0_payloads[0]
        self.assertEqual(sof0[5], 3)  # 3 components
        self.assertEqual(sof0[7], 0x21)  # Y 2x1 -> 4:2:2
        self.assertEqual(sof0[10], 0x11)  # Cb 1x1
        self.assertEqual(sof0[13], 0x11)  # Cr 1x1
        # Standard Annex K DHT lengths (DC=29 payload, AC=179 payload -> marker len 31/181)
        dht_lens = [len(body) + 2 for m, body in markers if m == 0xC4]
        self.assertEqual(dht_lens, [31, 181, 31, 181])
        # Independently decodable in Pillow
        with Image.open(io.BytesIO(jpg)) as im:
            self.assertEqual(im.size, (640, 480))

    def test_validate_mp4_clip_accepts_valid_and_rejects_malformed(self):
        valid = (
            _mp4_box(b'ftyp', b'mp42\x00\x00\x00\x00mp42isom')
            + _mp4_box(b'moov', b'\x00' * 16)
            + _mp4_box(b'mdat', b'\x00' * 32)
        )
        res = validate_mp4_clip(valid)
        self.assertEqual(res['format'], 'MP4')
        self.assertEqual([b[0] for b in res['boxes']], ['ftyp', 'moov', 'mdat'])

        # Missing required boxes
        with self.assertRaises(ValueError):
            validate_mp4_clip(_mp4_box(b'ftyp', b'mp42\x00\x00\x00\x00'))
        # Box size < 8
        with self.assertRaises(ValueError):
            validate_mp4_clip(b'\x00\x00\x00\x04ftyp' + b'\x00' * 20)
        # Trailing garbage (< 8 bytes)
        with self.assertRaises(ValueError):
            validate_mp4_clip(valid + b'\x00\x01\x02')
        # Extended size == 1 with declared 64-bit size < 16
        bad_ext = struct.pack('>I4sQ', 1, b'free', 12) + valid
        with self.assertRaises(ValueError):
            validate_mp4_clip(bad_ext)

    def test_validate_avchd_mts_checks_bdav_192b_packets(self):
        pkt = b'\x00\x00\x00\x01\x47' + b'\x00' * 187
        res = validate_avchd_mts(pkt * 3)
        self.assertEqual(res['format'], 'AVCHD_MTS')
        self.assertEqual(res['packets'], 3)

        bad_sync = b'\x00\x00\x00\x01\x00' + b'\x00' * 187
        with self.assertRaises(ValueError):
            validate_avchd_mts(pkt + bad_sync)
        with self.assertRaises(ValueError):
            validate_avchd_mts(b'\x47' * 188)

    @unittest.skipUnless(PIL_AVAILABLE, 'Pillow not installed in this Python interpreter')
    @unittest.skipUnless(shutil.which('mdir'), 'mtools is required to list the SDHC image')
    def test_sdhc_empty_seeded_and_corrupt_export(self):
        jpg = build_high_contrast_jpeg(320, 240)
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            empty_img = root / 'empty.img'
            create_sdhc_fat32_image(empty_img, size_gib=4)
            self.assertEqual(export_sd_tree(empty_img, root / 'out_empty'), [])

            seeded_img = root / 'seeded.img'
            create_sdhc_fat32_image(
                seeded_img,
                size_gib=4,
                files={'DCIM/100MSDCF/DSC00001.JPG': jpg},
            )
            exported = root / 'out_seeded'
            files = export_sd_tree(seeded_img, exported)
            self.assertEqual(files, ['DCIM/100MSDCF/DSC00001.JPG'])
            self.assertEqual((exported / 'DCIM/100MSDCF/DSC00001.JPG').read_bytes(), jpg)

            corrupt_img = root / 'corrupt.img'
            corrupt_img.write_bytes(b'\x00' * 4096)
            with self.assertRaises(RuntimeError):
                export_sd_tree(corrupt_img, root / 'out_corrupt')

    def test_count_nonblack_pixels_handles_comments_whitespace_and_truncation(self):
        with tempfile.TemporaryDirectory() as td:
            ppm = Path(td) / 'frame.ppm'
            ppm.write_bytes(
                b'P6\n# generated by test\n2 2 255\n'
                + b'\x00\x00\x00\x01\x00\x00\x00\x02\x00\x00\x00\x03'
            )
            self.assertEqual(count_nonblack_pixels(ppm), 3)

            bad = Path(td) / 'bad.ppm'
            bad.write_bytes(b'P6\n2 2\n255\n\x01\x02')
            with self.assertRaises(ValueError):
                count_nonblack_pixels(bad)

    def test_verify_format_result_accepts_clean_format_and_rejects_failures(self):
        self.assertTrue(callable(run_format_flow))
        clean_files = [
            'AVF_INFO/AVIN0001.BNP',
            'PRIVATE/M4ROOT/MEDIAPRO.XML',
        ]
        ok = verify_format_result(clean_files, 'sha-before', 'sha-after', 'returned_to_setup5_at_194s')
        self.assertFalse(ok['sentinel_present'])
        self.assertEqual(ok['file_count'], 2)
        self.assertEqual(ok['avf_info_files'], 1)
        self.assertEqual(ok['private_files'], 1)

        with self.assertRaises(RuntimeError):
            verify_format_result(clean_files, 'sha-before', 'sha-after', 'timeout')
        with self.assertRaises(RuntimeError):
            verify_format_result(
                ['DCIM/100MSDCF/SENTINEL.JPG', *clean_files],
                'sha-before',
                'sha-after',
                'returned_to_setup5_at_194s',
            )
        with self.assertRaises(RuntimeError):
            verify_format_result(clean_files, 'same-sha', 'same-sha', 'returned_to_setup5_at_194s')
        with self.assertRaises(RuntimeError):
            verify_format_result(['PRIVATE/M4ROOT/MEDIAPRO.XML'], 'a', 'b', 'returned_to_setup5_at_194s')
        with self.assertRaises(RuntimeError):
            verify_format_result(['AVF_INFO/AVIN0001.BNP'], 'a', 'b', 'returned_to_setup5_at_194s')

    @unittest.skipUnless(PIL_AVAILABLE, 'Pillow not installed in this Python interpreter')
    def test_build_sony_exif_app1_handles_short_inline_model_names(self):
        im = Image.new('RGB', (32, 24), (120, 80, 40))
        for model in ('A7C', 'A1', 'ILCE-6400'):
            jpg = encode_firmware_compliant_jpeg(im, model=model)
            with Image.open(io.BytesIO(jpg)) as decoded:
                exif = decoded.getexif()
                self.assertEqual(exif.get(0x010F), 'SONY')
                self.assertEqual(exif.get(0x0110), model)
        self.assertTrue(build_sony_exif_app1(32, 24, model='A7C').startswith(b'Exif\x00\x00'))

    def test_mbr_part1_offset_rejects_out_of_bounds_partition(self):
        with tempfile.TemporaryDirectory() as td:
            img = Path(td) / 'oob.img'
            mbr = bytearray(1024)
            mbr[446 + 4] = 0x0C
            struct.pack_into('<II', mbr, 446 + 8, 10, 100)  # 56 KiB > 1 KiB file
            mbr[510:512] = b'\x55\xaa'
            img.write_bytes(bytes(mbr))
            with self.assertRaisesRegex(RuntimeError, 'out of bounds'):
                _mbr_part1_offset(img)

    def test_capture_raw_cli_dispatch_passes_raw_jpeg_format(self):
        import contextlib
        import io
        from unittest import mock
        from tools.research import qemu_wbi_media_flows as flows

        for subcmd in ('capture-raw-jpeg', 'capture-raw'):
            with self.subTest(subcmd=subcmd):
                with mock.patch.object(flows, 'run_capture_flow', return_value={'flow': subcmd}) as m:
                    with mock.patch('sys.argv', ['qemu_wbi_media_flows', subcmd, '--out-dir', '/tmp/x', '--verify-reopen']):
                        with contextlib.redirect_stdout(io.StringIO()):
                            rc = flows.main()
                    self.assertEqual(rc, 0)
                    m.assert_called_once()
                    self.assertEqual(m.call_args.kwargs['file_format'], 'raw+jpeg')
                    self.assertTrue(m.call_args.kwargs['verify_reopen'])

    def test_set_file_format_raw_jpeg_verifies_menu_open_and_exit_with_retry(self):
        from unittest import mock
        from tools.research.qemu_wbi_media_flows import set_file_format_raw_jpeg

        sess = mock.MagicMock()
        # First menu press stays in liveview (300000), retry opens menu (40000),
        # submenu opens (40000), first exit stays in menu (40000), retry returns to liveview (305000).
        sess.screendump.side_effect = [
            ('p1', 300000),
            ('p2', 40000),
            ('p3', 40000),
            ('p4', 40000),
            ('p5', 305000),
        ]
        nav = set_file_format_raw_jpeg(sess)
        self.assertEqual(nav, {
            'menu_open_nonblack': 40000,
            'menu_file_format_nonblack': 40000,
            'menu_exit_nonblack': 305000,
        })
        keys = [c.args[0] for c in sess.press.call_args_list]
        self.assertEqual(keys, ['menu', 'menu', 'center', 'disp', 'center', 'menu', 'menu'])

        sess_fail = mock.MagicMock()
        sess_fail.screendump.side_effect = [('p1', 300000), ('p2', 300000)]
        with self.assertRaisesRegex(RuntimeError, 'Menu did not open cleanly'):
            set_file_format_raw_jpeg(sess_fail)


if __name__ == '__main__':
    unittest.main()
