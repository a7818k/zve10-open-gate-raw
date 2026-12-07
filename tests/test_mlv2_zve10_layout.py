"""Mod Loader v2 retargeted to the ZV-E10 2.02 build 8.2.7.6 (E2770).

Binary checks run only when the 2.02 libraries are present (firmware is never committed): ZVE10_LIB_DIR,
else the fw_profiles cache (FW_PROFILES_CACHE or .cache/fw-cache) entry zve10-fw202-8276/usr/lib.
The wiring checks always run and keep the C/assembly sources in step with zve10_layout.py.
"""

import os
import re
import struct
import unittest
from pathlib import Path
from unittest import mock

from tools.native_camera.mlv2 import zve10_layout as layout

ROOT = Path(__file__).resolve().parents[1]
MLV2 = ROOT / 'tools/native_camera/mlv2'
_CACHE = Path(os.environ.get('FW_PROFILES_CACHE', ROOT / '.cache/fw-cache'))
LIB_DIR = Path(os.environ.get('ZVE10_LIB_DIR', _CACHE / 'zve10-fw202-8276/usr/lib'))


def _target_block(text: str, macro: str) -> str:
    """Source text between '#elif defined(MACRO)' / '#ifdef MACRO' and the next preprocessor branch."""
    m = re.search(r'#(?:elif defined\(|ifdef )' + macro + r'\)?\n(.*?)\n#(?:elif|else|endif)', text, re.S)
    if not m:
        raise AssertionError(f'{macro} block not found')
    return m.group(1)


@unittest.skipUnless((LIB_DIR / 'viewUnified2.so').is_file(), 'ZV-E10 2.02 libraries not present in this checkout')
class TestZve10Binaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.view = (LIB_DIR / 'viewUnified2.so').read_bytes()

    def test_layout_verifies_against_the_202_files(self):
        out = layout.from_dir(LIB_DIR)
        self.assertEqual((out['set_root']['offset'], out['refresh']['offset'], out['open_item']['offset']),
                         (0x861EE8, 0x862320, 0x86292C))
        self.assertTrue(all(out[k]['aligned'] for k in ('set_root', 'refresh', 'open_item')))
        self.assertEqual((out['rect_tbl1_slot6']['offset'], out['rect_tbl2_slot6']['offset']), (0xA8B278, 0xA8B2F8))
        self.assertEqual(out['cave']['shim_offset'], 0x2800)

    def test_ilce7c_refresh_prologue_is_not_in_the_202_build(self):
        # The ILCE-7C/6400 row draw starts 2de9f04f 9bb0 06af 0446 07f12000; fw_profiles looked for it.
        self.assertEqual(self.view.count(bytes.fromhex('2de9f04f9bb006af044607f12000')), 0)
        self.assertEqual(self.view[0x862320:0x862330], layout.HOOKS['refresh']['original'])

    def test_rectangle_table_2_has_no_trailing_constant(self):
        # On the ILCE-6400/6400A/7C a 4-byte constant follows slot 6 of table 2; here the next table does.
        nxt = layout.RECT_TABLES['rect_tbl2_slot6']['zve10'] + 8
        self.assertEqual(self.view[nxt:nxt + 4], bytes.fromhex('00600702'))

    def test_other_build_is_refused(self):
        with self.assertRaises(layout.LayoutMismatch):
            layout.verify(self.view, expect_sha256='0' * 64)
        for site in ('set_root', 'refresh', 'open_item'):
            data = bytearray(self.view)
            data[layout.HOOKS[site]['zve10'] + 2] ^= 1
            with self.assertRaises(layout.LayoutMismatch):
                layout.verify(bytes(data), expect_sha256=None)

    def test_rx_segment_is_the_202_one(self):
        # The harnesses map VIEW_RX_FILESZ bytes of the file; verify() pins it to the RX p_filesz.
        phoff, phentsize, phnum = struct.unpack_from('<I', self.view, 0x1C)[0], *struct.unpack_from('<HH', self.view, 0x2A)
        rx = [phoff + i * phentsize for i in range(phnum)
              if struct.unpack_from('<I', self.view, phoff + i * phentsize)[0] == 1
              and struct.unpack_from('<I', self.view, phoff + i * phentsize + 24)[0] & 1]
        self.assertEqual(len(rx), 1)
        self.assertEqual(struct.unpack_from('<I', self.view, rx[0] + 16)[0], layout.VIEW_RX_FILESZ)
        data = bytearray(self.view)
        struct.pack_into('<I', data, rx[0] + 16, layout.VIEW_RX_FILESZ - 0x100)
        with self.assertRaises(layout.LayoutMismatch):
            layout.verify(bytes(data), expect_sha256=None)

    def test_plt_entry_of_another_import_is_refused(self):
        # 0x10 below setTextDirect: the veneer of another import (same 4 bytes, wrong symbol).
        wrong = {**layout.CONSTANTS, 'SET_TEXT': {**layout.CONSTANTS['SET_TEXT'], 'zve10': 0x1871D0 - 0x10}}
        with mock.patch.object(layout, 'CONSTANTS', wrong):
            with self.assertRaises(layout.LayoutMismatch):
                layout.verify(self.view, expect_sha256=None)

    def test_resume_points_follow_the_replayed_bytes(self):
        self.assertEqual(layout.HOOKS['set_root']['resume'], (0x861EE8 + 16, 0x861EE8 + 0x1C))
        self.assertEqual(layout.HOOKS['refresh']['resume'], (0x862320 + len(layout.HOOKS['refresh']['replay']),))
        self.assertEqual(layout.HOOKS['open_item']['resume'], (0x86292C + len(layout.HOOKS['open_item']['replay']),))

    def test_v1_anchor_fits_before_the_page_end(self):
        a = layout.V1_ANCHOR
        self.assertEqual(a['offset'], a['bss_vaddr'] + a['bss_size'])
        self.assertLessEqual(a['offset'] + 8, (a['offset'] + 0xFFF) & ~0xFFF)


class TestZve10Wiring(unittest.TestCase):
    def test_header_constants_match_the_layout(self):
        block = _target_block((MLV2 / 'mlv2.h').read_text(encoding='utf-8'), 'MLV2_TARGET_ZVE10')
        for name, value in (('MLV2_SET_TEXT_OFF', layout.CONSTANTS['SET_TEXT']['zve10']),
                            ('MLV2_SET_MODE_OFF', layout.CONSTANTS['SET_MODE']['zve10']),
                            ('MLV2_MENU_REFRESH_OFF', layout.MENU_REFRESH)):
            m = re.search(rf'#define {name}\s+(0x[0-9a-fA-F]+)u', block)
            self.assertIsNotNone(m, name)
            self.assertEqual(int(m.group(1), 16), value, name)
        self.assertIn(f'(MLV2_REF_VIEW_BASE + 0x{layout.V1_ANCHOR["offset"]:x}u)', block)
        self.assertNotIn('MLV2_MENU_TAB', block)       # the ILCE-6400 members (default block) apply

    def test_menu_members_are_the_ilce6400_defaults(self):
        header = (MLV2 / 'mlv2.h').read_text(encoding='utf-8')
        default = header[header.index('#ifndef MLV2_MENU_TAB'):]
        for macro, field in (('MLV2_MENU_TAB', 'tab'), ('MLV2_MENU_PAGE', 'page'), ('MLV2_MENU_ROW', 'row'),
                             ('MLV2_MENU_TITLE', 'title'), ('MLV2_MENU_ROWS', 'rows'),
                             ('MLV2_MENU_ROW_STRIDE', 'row_stride'), ('MLV2_ROW_LABEL', 'row_label'),
                             ('MLV2_ROW_VALUE', 'row_value'), ('MLV2_MENU_TABBAR_ICON', 'tabbar_icon')):
            m = re.search(rf'#define {macro}\s+(0x[0-9a-fA-F]+)u', default)
            self.assertEqual(int(m.group(1), 16), layout.MENU_FIELDS[field]['zve10'], macro)
            self.assertEqual(layout.MENU_FIELDS[field]['zve10'], layout.MENU_FIELDS[field]['a6400'], field)
        no_refresh = re.search(r'#if ([^\n]*)\n#define MLV2_NO_MENU_REFRESH', header).group(1)
        self.assertNotIn('MLV2_TARGET_ZVE10', no_refresh)    # the core calls the native 2.02 menu refresh

    def test_guard_constants_and_original_bytes_match_the_layout(self):
        text = (MLV2 / 'mlv2_guard.c').read_text(encoding='utf-8')
        block = _target_block(text, 'MLV2_TARGET_ZVE10')
        for macro, value in (('HOOK_SET_ROOT', layout.HOOKS['set_root']['zve10']),
                             ('HOOK_REFRESH', layout.HOOKS['refresh']['zve10']),
                             ('HOOK_OPEN_ITEM', layout.HOOKS['open_item']['zve10']),
                             ('RECT_TBL1_SLOT6', layout.RECT_TABLES['rect_tbl1_slot6']['zve10']),
                             ('RECT_TBL2_SLOT6', layout.RECT_TABLES['rect_tbl2_slot6']['zve10']),
                             ('RECT_TBL1_SLOT6_FW200', layout.RECT_TABLES['rect_tbl1_slot6']['zve10']),
                             ('RECT_TBL2_SLOT6_FW200', layout.RECT_TABLES['rect_tbl2_slot6']['zve10'])):
            self.assertIn(f'#define {macro:<21} (REF_VIEW_BASE + 0x{value:x}u)', block)

        def array(src, name):
            m = re.search(rf'orig_{name}\[\d+\] = \{{(.*?)\}};', src, re.S)
            return bytes(int(x, 16) for x in re.findall(r'0x([0-9a-f]{2})', m.group(1)))

        zve = text[text.index('#ifdef MLV2_TARGET_ZVE10\n/* ZV-E10 2.02 (E2770): the row draw'):]
        self.assertEqual(array(zve[:zve.index('#else')], 'refresh'), layout.HOOKS['refresh']['original'])
        common = text[text.index('#else\nstatic const unsigned char orig_set_root[16]'):text.index('#define SET_ROOT_PAD 0u')]
        self.assertEqual(array(common, 'set_root'), layout.HOOKS['set_root']['original'])
        self.assertEqual(array(common, 'open_item'), layout.HOOKS['open_item']['original'])

    def test_trampoline_replays_the_202_prologues(self):
        text = (MLV2 / 'mlv2_trampoline.S').read_text(encoding='utf-8')
        block = _target_block(text, 'MLV2_TARGET_ZVE10')
        for name, macro in (('set_root', 'HOOK_SET_ROOT_OFF'), ('refresh', 'HOOK_REFRESH_OFF'),
                            ('open_item', 'HOOK_OPEN_ITEM_OFF')):
            self.assertIn(f'#define {macro:<18} 0x{layout.HOOKS[name]["zve10"]:x}', block)
        replay = text[text.index('#elif defined(MLV2_TARGET_ZVE10)\n    /* ZV-E10 2.02 frame'):]
        self.assertIn('sub sp, #116\n    add r7, sp, #24\n    mov r5, r0\n    add.w r0, r7, #36\n#else', replay)

    def test_core_uses_the_202_libobj_symbols(self):
        block = _target_block((MLV2 / 'core.c').read_text(encoding='utf-8'), 'MLV2_TARGET_ZVE10')
        for name, row in (('REF_EVMGR_DIRECT', 'event_mgr'), ('REF_OP_NEW', 'event_new'),
                          ('REF_EV_CTOR', 'event_ctor'), ('REF_EVMGR_PUSH', 'event_push')):
            m = re.search(rf'#define {name}\s+\(REF_LIBOBJ_BASE \+ 0x([0-9a-f]+)u\)', block)
            self.assertIsNotNone(m, name)
            self.assertEqual(int(m.group(1), 16), layout.LIBOBJ_EVENTS[row]['zve10'], name)
        self.assertEqual(layout.LIBOBJ_EVENTS['event_new']['zve10'] & 1, 0)    # ARM half of the PLT entry
        for row in ('event_ctor', 'event_push'):
            self.assertEqual(layout.LIBOBJ_EVENTS[row]['zve10'] & 1, 1)       # Thumb entries

    def test_build_and_package_know_the_target(self):
        self.assertIn('"zv_e10"', (MLV2 / 'package.py').read_text(encoding='utf-8'))
        build = (MLV2 / 'build_wsl.sh').read_text(encoding='utf-8')
        self.assertIn('target_defs=(-DMLV2_TARGET_ZVE10=1)', build)
        ci = (ROOT / '.github/workflows/ci.yml').read_text(encoding='utf-8')
        self.assertIn('MLV2_TARGET=zv_e10 bash tools/native_camera/mlv2/build_wsl.sh', ci)

    def test_zve10_offsets_differ_from_the_other_targets(self):
        for row in layout.HOOKS.values():
            self.assertNotIn(row['zve10'], (row['a7c'], row['a6400']))
        for row in layout.CONSTANTS.values():
            self.assertNotIn(row['zve10'], (row['a7c'], row['a6400']))


if __name__ == '__main__':
    unittest.main()
