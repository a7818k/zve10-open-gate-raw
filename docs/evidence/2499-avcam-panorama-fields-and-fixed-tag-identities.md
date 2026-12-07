# E2499 — Panorama metadata projection and eight fixed tag identities

All eight fixed `av-cam` tag items remain UNMAPPED. The corrected ILCE-6400 v2.00 index gives zero `string_ref` and `string_pointer` rows for 20 distinct string starts shared across 24 tag memberships. The S2A items are `seq_makePanoramaMakerNoteData` and `seq_panoramaResize`. The S2C items are `cmp_fill_validArea` and `cmp_resizeMirror`. The S9R items are `JpegSweepInfo`, `JpegResizeEncodeInfo`, `PanoramaResize` and `PanoramaResizeEncode`. Each item carries a separate grade within the fixed 748-tag denominator. A verified consumer of the exact item is needed for LOCATED. The total grade change is zero.

E2459 screened the S9R formats and false relative candidates within stock ORIL. E4018 and E4020 screened the related logger strings on the different live-image identity `dd8f8d0c…`. E2499 extends the search outside ORIL to regular files beneath the unpacked stock partition-image members, skipping symlinks and the excluded `kmod` and `network` subtrees. Each of the two independent stock roots yields 788 examined files and the same content manifest SHA-256 `e4dffea732a17de8be449448409276dfdee9863aa520885fc557c0c7209115bc`. All eight exact label substrings are confined to `av-cam.bin`. None of the 787 companion files contains any of the 20 stock string-start addresses as a little-endian word at any offset. The receipt includes separate positive name controls in stock playback libraries and a hash for the separate named `sa_sweep_panorama.bin` asset. The census covers those raw spellings and start addresses. Renamed or encoded cross-component references require additional evidence.

## Verified numerical playback metadata

Stock `libmpr.so` declares two distinct exported methods. The 64-byte `PubUtil::ConvPanoramaInfoPub2Mpr(bool,bool,bool,PubExif::PanoramaInfo*,MPR::PanoramaInfo*)` is at Thumb entry `0x72345c`. `PlayStill::GetPanoramaInfo(MPR::PanoramaInfo*)` is at `0x3c9d38`. The getter's successful projection block `0x3c9d84..0x3c9dc6` independently reproduces the converter's output layout from a temporary input record at `r7+4`. Its reads at `r7+0x10/14/18/1c/20` correspond to record offsets `0xc/10/14/18/1c`. The first, second and third converter flags correspond respectively to getter bytes at `r7+0x47/45/46`. This is static corroboration of the projection. No complete playback or file reader was executed.

| Destination | Original converter instruction | Calculation |
| --- | --- | --- |
| byte +0 | `0x723466` or `0x723494` | First flag |
| word +4 | `0x723474` or `0x723490` | Preserved if first flag is clear. Otherwise 255 when third flag is clear, or input word +0xc for enum 0 or 1, with other enum values mapped to 255. |
| byte +8 | `0x723478` or `0x72348e` | Third flag when first flag is set. Otherwise preserved. |
| four words +0xc through +0x18 | `0x72347c/80/86/88` | Ordered input words at +0x10, +0x14, +0x18, +0x1c only when both first and third flags are set. |
| byte +0x1c | `0x723496` | Second flag, independent of the other flags. |

The full converter native replay covers six flag and enum cases, all compare the full 32-byte destination to an independent field calculation, preserve input, return zero, restore SP and reach the caller sentinel in 64 instructions or fewer. Cases use source words `12345678,8091a2b3,c4d5e6f7,11223344` as distinguishable fixtures. Field offsets and order are verified. The exact photographic meaning and on-disk tag numbers of those four words remain unknown.

The first missing dependency for an av-cam tag grade is an identity-matched reference or registration tying an exact fixed label to a genuine consumer. The playback methods identify `PubExif::PanoramaInfo` and `MPR::PanoramaInfo`. No packaged evidence observed ties either type to `JpegSweepInfo`, `JpegResizeEncodeInfo` or the retained resize or MakerNote diagnostic formats.


## Reproduction

Extract the stock partition tar separately twice. Set `ROOT_A` and `ROOT_B` to their `firmware.tar_unpacked` directories. The stock ILCE-6400 v2.00 ORIL image has 16,674,456 bytes and SHA-256 `90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e`. Its base is `0x635c6000`. Use Python with assertions and Unicorn 2.1.4. Save the Python fence as `panorama_fields.py` beside `index_identity.py` from [E2450](2450-avcam-makernote-parent-field-windows.md) in a temporary directory named by `PACKET`. Set `IMAGE_A` to the ORIL file in the first root for indexing. Use pyelftools 0.33.

From the repository root, build the index with `python -B -m tools.research.avcam_indexer index "$IMAGE_A" --out "$PACKET/index"`. The expected logical SHA-256 is `e41c44f2695b38229bee2d5c1c0ccb3c0a0e9636251550bf07e862eb5eeb22b1`.

```sh
INDEX="$PACKET/index/avcam_map.sqlite"
python -B "$PACKET/panorama_fields.py" "$ROOT_A" "$INDEX" > "$PACKET/receipt-a.json"
python -B "$PACKET/panorama_fields.py" "$ROOT_B" "$INDEX" > "$PACKET/receipt-b.json"
cmp "$PACKET/receipt-a.json" "$PACKET/receipt-b.json"
```

Both receipts have SHA-256 `1fb39f21672a5c3a91ad6356832346f08c2e7596e88eaf71a7e97845736ad7cb`.

## panorama_fields.py

```python
"""Static stock package census and isolated native panorama metadata conversion."""
import io
import json
from hashlib import sha256
from pathlib import Path
import sqlite3
import struct
import sys

from elftools.elf.elffile import ELFFile
from unicorn import Uc, UC_ARCH_ARM, UC_MODE_THUMB, UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import UC_ARM_REG_LR, UC_ARM_REG_PC, UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2, UC_ARM_REG_R3, UC_ARM_REG_SP

from index_identity import IMAGE_SHA256, verify_index

LABELS = {
    'seq_makePanoramaMakerNoteData': 1, 'seq_panoramaResize': 2,
    'cmp_fill_validArea': 1, 'cmp_resizeMirror': 1,
    'PanoramaResize': 5, 'PanoramaResizeEncode': 10, 'JpegSweepInfo': 2,
    'JpegResizeEncodeInfo': 2,
}
STOCK_MPR = '40a86215a4a03d30be0f12a492739898c509a5eb221586e774478c545b09bb12'
PHOTOS = ('PanoramaSize', 'GetPanoramaInfo', 'ConvPanoramaInfoPub2Mpr')
ENTRY = 0x72345c


def digest(blob):
    return sha256(blob).hexdigest()


def inspect_tags(index):
    with sqlite3.connect(Path(index).resolve().as_uri()+'?mode=ro', uri=True) as db:
        records = {}
        for tag, count in LABELS.items():
            items = db.execute('select va from string join string_tag on va=string_va where tag=? order by va',
                               (tag,)).fetchall()
            assert len(items) == count
            rows = []
            for (va,) in items:
                refs = [db.execute(f'select count(*) from {table} where string_va=?', (va,)).fetchone()[0]
                        for table in ('string_ref','string_pointer')]
                assert refs == [0, 0]
                rows.append(hex(va))
            records[tag] = rows
    return records


def census(root, records):
    image_path = 'nflasha3_unpacked/av-cam.bin'
    pointers = {struct.pack('<I', int(va, 16)) for values in records.values() for va in values}
    candidates = []
    matches = {}
    manifest = sha256()
    for path in sorted(root.glob('*_unpacked/**/*')):
        relative = path.relative_to(root)
        if path.is_symlink() or not path.is_file() or {'kmod', 'network'}.intersection(relative.parts):
            continue
        candidates.append(relative.as_posix())
        content = path.read_bytes()
        if relative.as_posix() != image_path:
            assert all(pointer not in content for pointer in pointers), relative
        manifest.update((relative.as_posix()+' '+digest(content)+'\n').encode())
        counts = {term: content.count(term.encode()) for term in (*LABELS, *PHOTOS)
                  if term.encode() in content}
        if counts:
            matches[relative.as_posix()] = counts
    assert digest((root / image_path).read_bytes()) == IMAGE_SHA256
    assert {p for p, hits in matches.items() if hits.keys() & LABELS.keys()} == {image_path}
    return len(candidates), manifest.hexdigest(), matches


def symbol_text(elf, token, thumb_symbol, byte_count):
    symbols = [sym for sym in elf.get_section_by_name('.dynsym').iter_symbols() if token in sym.name]
    assert len(symbols) == 1
    sym, = symbols
    assert sym['st_value'] == thumb_symbol and sym['st_size'] == byte_count
    section = elf.get_section(sym['st_shndx'])
    offset = (thumb_symbol & ~1) - section['sh_addr']
    return sym.name, section.data()[offset:offset+byte_count]


def expected_output(first, second, third, orientation, values, start):
    expected = bytearray(start)
    expected[0] = first
    expected[0x1c] = second
    if first:
        struct.pack_into('<I', expected, 4, orientation if third and orientation in (0, 1) else 255)
        expected[8] = third
        if third:
            struct.pack_into('<4I', expected, 0xc, *values)
    return bytes(expected)


def replay(text):
    source, dest, stack, stop = 0x10000, 0x11000, 0x12f00, 0x13000
    values = (0x12345678, 0x8091a2b3, 0xc4d5e6f7, 0x11223344)
    receipts = []
    for first, second, third, orientation in ((0,0,1,1),(0,1,0,0),(1,0,0,1),(1,1,1,0),(1,0,1,1),(1,1,1,2)):
        uc = Uc(UC_ARCH_ARM, UC_MODE_THUMB)
        uc.mem_map(ENTRY & ~0xfff, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(ENTRY, text)
        uc.mem_map(source, 0x3000, UC_PROT_READ | UC_PROT_WRITE)
        uc.mem_map(stop, 0x1000, UC_PROT_READ | UC_PROT_EXEC)
        source_image = b'\x6b'*12 + struct.pack('<5I', orientation, *values)
        initial = bytes(range(0x20,0x40))
        uc.mem_write(source, source_image)
        uc.mem_write(dest, initial)
        uc.mem_write(stack, struct.pack('<I', dest))
        for reg, value in ((UC_ARM_REG_R0,first), (UC_ARM_REG_R1,second), (UC_ARM_REG_R2,third),
                           (UC_ARM_REG_R3,source),(UC_ARM_REG_SP,stack),(UC_ARM_REG_LR,stop|1)):
            uc.reg_write(reg,value)
        uc.emu_start(ENTRY|1, stop, count=64)
        output = bytes(uc.mem_read(dest, len(initial)))
        assert output == expected_output(first, second, third, orientation, values, initial)
        assert bytes(uc.mem_read(source,len(source_image))) == source_image
        assert uc.reg_read(UC_ARM_REG_PC) == stop and uc.reg_read(UC_ARM_REG_SP) == stack
        assert uc.reg_read(UC_ARM_REG_R0) == 0
        receipts.append({'flags': [first,second,third], 'input_orientation': orientation, 'output': output.hex()})
    return receipts


def main():
    root = Path(sys.argv[1]) / '0700_part_image/dev'
    index = sys.argv[2]
    index_sha = verify_index(index)
    part = root / 'nflasha15_unpacked'
    library = (part / 'lib/libmpr.so').read_bytes()
    assert digest(library) == STOCK_MPR
    elf = ELFFile(io.BytesIO(library))
    converter, text = symbol_text(elf, 'ConvPanoramaInfoPub2Mpr', ENTRY|1, 64)
    getter, getter_text = symbol_text(elf, 'PlayStill15GetPanoramaInfo', 0x3c9d39, 160)
    records = inspect_tags(index)
    count, manifest, hits = census(root, records)
    print(json.dumps({'corrected_index': index_sha, 'zero_reference_rows': records,
                      'companion_absolute_pointer_hits': 0,
                      'package_census_files': count, 'package_census_manifest_sha256': manifest,
                      'package_term_counts': hits, 'libmpr_sha256': STOCK_MPR,
                      'sa_sweep_panorama_sha256': digest((part / 'sabin/sa_sweep_panorama.bin').read_bytes()),
                      'converter': [converter, hex(ENTRY), digest(text)],
                      'getter': [getter, '0x3c9d38', digest(getter_text)], 'cases': replay(text)},
                     indent=2, sort_keys=True))


if __name__ == '__main__':
    assert __debug__
    main()
```
