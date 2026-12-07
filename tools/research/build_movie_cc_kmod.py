"""Build the kernel-space movie CC hook module (BM-3.5, E9281).

The module is assembled from ``tools/native_camera/movie_cc_hook.S`` (the
trampoline and the dispatcher redirect template) and
``tools/native_camera/movie_cc_kmod.c`` (fail-closed install/restore), then
linked with the redirected ``usbg_video.ko`` carrier exactly as the E0403/
E0407 helper modules: the carrier contributes its vermagic and its 316-byte
``.gnu.linkonce.this_module`` struct, its code stays linked but unreachable, and
``__this_module``'s init/exit relocations point at this module's
``init_module``/``cleanup_module``.

User space reaches the kernel allocation through the ordinary module loader
(``sys_init_module``, ARM syscall 128). The linker is the zig-bundled LLVM
linker, so no WSL toolchain is needed.

Usage:
    python3 -m tools.research.build_movie_cc_kmod --kallsyms KS.txt \
        --output-dir artifacts/tests/qemu-cp41/kmod

Prints a JSON receipt (module bytes, SHA-256, vermagic, audit).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

from elftools.elf.elffile import ELFFile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from tools.research import build_debug_patch_module as carrier_tool  # noqa: E402

SOURCE = ROOT / 'tools/native_camera/movie_cc_kmod.c'
HOOK = ROOT / 'tools/native_camera/movie_cc_hook.S'
IDENTITY = ROOT / 'tools/native_camera/movie_cc_modinfo.S'
CARRIER = ROOT / 'artifacts/tests/qemu-cp12/payload/extract/firmware.tar_unpacked/' \
                 '0700_part_image/dev/nflasha15_unpacked/kmod/usbg_video.ko'
CARRIER_SHA = 'd385a051bf01b0e5ea37412623ae85cfe3cda76ab0d11e61d111994ca9fbf4fb'
NAME = 'movie_cc_hook'

TARGET = 'arm-linux-musleabi'
COMMON = [
    '-target', TARGET, '-mcpu=cortex_a5', '-mfloat-abi=softfp',
    '-std=gnu11', '-O2', '-Wall', '-Wextra', '-Werror',
    '-ffreestanding', '-fno-builtin', '-fno-pic', '-fno-pie',
    '-fno-stack-protector', '-fno-common', '-fno-builtin-memcpy', '-fno-builtin-memset',
    '-fno-unwind-tables', '-fno-asynchronous-unwind-tables',
]
THUMB = ['-mthumb']
ARM = ['-marm']

DISPATCH_VA = 0x63D8FEC6
CALLEE_VA = 0x63AD4418
# The redirect replaces the stock `bl 0x63ad4418` at dispatch + 6 and the two
# `mov r0,r5; mov r1,r4` halfwords at dispatch + 10 with the PC-relative literal
# load and its word; the trampoline resumes at the stock `bl 0x63ad2178`.
PATCH_VA = DISPATCH_VA + 6
RESUME_VA = DISPATCH_VA + 14


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def run(argv: list[str]) -> None:
    proc = subprocess.run([str(a) for a in argv], cwd=str(ROOT), capture_output=True,
                          text=True)
    if proc.returncode != 0:
        sys.stderr.write(proc.stdout + proc.stderr)
        raise SystemExit(f'command failed ({proc.returncode}): {" ".join(map(str, argv))}')


def check_patch(ko: Path) -> dict:
    """Static check of the shipped hook: placement and a loader-compatible relocation set."""
    with ko.open('rb') as handle:
        elf = ELFFile(handle)
        text = elf.get_section_by_name('.text')
        text_index = elf.get_section_index('.text')
        symbols = {s.name: s for s in elf.get_section_by_name('.symtab').iter_symbols()}
        for name in ('movie_cc_trampoline', 'movie_cc_hits', 'init_module', 'cleanup_module'):
            if name not in symbols:
                raise SystemExit(f'{name} is not defined in the module')
        if symbols['movie_cc_trampoline']['st_shndx'] != text_index:
            raise SystemExit('trampoline is not in .text')
        if not symbols['movie_cc_trampoline']['st_value'] & 1:
            raise SystemExit('trampoline symbol has no Thumb bit')
        types = {}
        for sec in elf.iter_sections():
            if sec.name.startswith('.rel') and 'debug' not in sec.name:
                for rel in sec.iter_relocations():
                    types.setdefault(rel['r_info_type'], 0)
                    types[rel['r_info_type']] += 1
        # The 3.0.27 ARM loader rejected R_ARM_THM_MOVW_ABS_NC (47) on the guest as
        # "unknown relocation: 47"; the build must not emit it again.
        if 47 in types or 48 in types:
            raise SystemExit(f'Thumb MOVW/MOVT relocations are not loadable here: {types}')
        return {
            'relocation_types': {str(k): v for k, v in sorted(types.items())},
            'trampoline_offset': symbols['movie_cc_trampoline']['st_value'],
            'trampoline_thumb_bit': bool(symbols['movie_cc_trampoline']['st_value'] & 1),
            'trampoline_section': '.text',
            'resume_thumb': f'0x{RESUME_VA | 1:08x}',
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--kallsyms', type=Path, required=True,
                        help='live /proc/kallsyms capture from the guest')
    parser.add_argument('--carrier', type=Path, default=CARRIER)
    parser.add_argument('--source', type=Path, default=SOURCE)
    parser.add_argument('--hook', type=Path, default=HOOK)
    parser.add_argument('--identity', type=Path, default=IDENTITY)
    parser.add_argument('--name', default=NAME)
    parser.add_argument('--output-dir', type=Path, required=True)
    parser.add_argument('--trace', action='store_true',
                        help='diagnostic build: printk the first dispatcher entries')
    parser.add_argument('--diag-expect-word', default=None,
                        help='diagnostic refusal build: expect this first word instead of stock')
    parser.add_argument('--cc-row', default=None,
                        help='E9287 activation build: MOV/MON LutMode byte to write (0x00/0x01/0x02 '
                             '= 3D table, 0x10 = table 0 with ConvSD, 0xff = bypass) plus a staged '
                             'RefAdr[0] table; omit for the E9285 baseline')
    parser.add_argument('--prepare-only', action='store_true')
    parser.add_argument('--audit-only', action='store_true')
    args = parser.parse_args()

    out = args.output_dir.resolve()
    out.mkdir(parents=True, exist_ok=True)
    (out / 'final').mkdir(exist_ok=True)
    if digest(args.carrier) != CARRIER_SHA:
        raise SystemExit('carrier identity mismatch')
    cc_row = None
    if args.cc_row:
        cc_row = int(args.cc_row, 0)
        # Bits 5-6 = LUT type (0 = 3D), bits 0-3 = table index (0..2), bit 4 = ConvSD
        # (FUN_63ad08c8: ConvSD = 1 only when LutMode != 0xFF, (LutMode & 0x60) == 0 and
        # bit 4 is set). 0x10 therefore selects RefAdr[0] with the BT.601<->709 conversion.
        if cc_row not in (0x00, 0x01, 0x02, 0x10, 0xFF):
            raise SystemExit(f'--cc-row {args.cc_row}: not a known LutMode encoding')
    receipt = {
        'carrier': str(args.carrier), 'carrier_sha256': digest(args.carrier),
        'source': str(args.source), 'source_sha256': digest(args.source),
        'hook': str(args.hook), 'hook_sha256': digest(args.hook),
        'identity': str(args.identity), 'identity_sha256': digest(args.identity),
        'name': args.name,
        'dispatch_va': f'0x{DISPATCH_VA:08x}',
        'patch_va': f'0x{PATCH_VA:08x}',
        'callee_va': f'0x{CALLEE_VA:08x}',
        'resume_thumb': f'0x{RESUME_VA | 1:08x}',
        'diag_expect_word': args.diag_expect_word,
        'cc_row_lutmode': (f'0x{cc_row:02x}' if cc_row is not None else None),
    }

    if not args.audit_only:
        carrier_tool.KALLSYMS = args.kallsyms
        if args.prepare_only:
            (out / 'carrier-manifest.json').write_text(json.dumps(receipt, indent=2) + '\n')
            print(out / 'carrier-manifest.json')
            return 0
        defines = [
            f'-DMOVIE_CC_CALLEE_LO=0x{CALLEE_VA & 0xffff:04x}',
            f'-DMOVIE_CC_CALLEE_HI=0x{CALLEE_VA >> 16:04x}',
            f'-DMOVIE_CC_RESUME_THUMB=0x{RESUME_VA | 1:08x}',
        ]
        cflags = list(COMMON) + ARM
        if args.diag_expect_word:
            cflags.append(f'-DMOVIE_CC_DIAG_EXPECT={args.diag_expect_word}')
        if cc_row is not None:
            cflags.append(f'-DMOVIE_CC_LUTMODE={cc_row:#04x}')
        if args.trace:
            cflags.append('-DMOVIE_CC_TRACE')
        run(['zig', 'cc', *cflags, '-c', args.source, '-o', out / f'{args.name}.o'])
        if args.trace:
            defines.append('-DMOVIE_CC_TRACE')
        run(['zig', 'cc', *COMMON, *THUMB, *defines, '-c', args.hook,
             '-o', out / f'{args.name}_hook.o'])
        run(['zig', 'cc', *COMMON, '-c', args.identity, '-o', out / f'{args.name}_id.o'])
        run(['zig', 'ld.lld', '-r', '-o', out / 'final' / f'{args.name}.ko',
             out / f'{args.name}.o', out / f'{args.name}_hook.o',
             out / f'{args.name}_id.o'])

    ko = out / 'final' / f'{args.name}.ko'
    carrier_tool.KALLSYMS = args.kallsyms
    receipt = carrier_tool.audit(ko, args.carrier, receipt, args.name)
    receipt.update(check_patch(ko))
    (out / 'manifest.json').write_text(json.dumps(receipt, indent=2) + '\n')
    keys = ['module_bytes', 'module_sha256', 'vermagic', 'audit',
            'undefined_symbols', 'relocation_types', 'trampoline_offset']
    print(json.dumps({k: receipt.get(k) for k in keys}, indent=2))
    return 0


if __name__ == '__main__':
    sys.exit(main())
