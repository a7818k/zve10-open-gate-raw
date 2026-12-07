"""Read the IMOLA codec-limits report (CODEC_LIMITS=1, CODEC_REPORT=PATH) and check a clip against it.

The QEMU movie codec is a high-level model: it encodes no real picture. With the opt-in
codec-limits layer it writes access units whose size follows the bit rate av-cam asked for,
and it reports the requested load with its headroom against reference values. Each
reference carries a class:

- A: proven in the firmware or on the camera (e.g. the ES ring av-cam allocates).
- B: external standard, not a hardware capacity (H.264 Annex A levels, SD speed classes).
- C: estimate (e.g. 978,222 macroblocks/s, the stock 1080p119.88 request, as a reference point).
- operator: a reference value set on the command line (CODEC_REF_*), not a standard.

Classes B, C and operator are report-only: an ``exceeds`` flag is a measurement, never a verdict
that the camera would fail.

  python -m tools.research.qemu_codec_report REPORT.jsonl [--clip C0001.MP4] [--json]
"""
from __future__ import annotations

import argparse
import json
import struct
from pathlib import Path

# ITU-T H.264 Annex A, Table A-1: level_idc -> (MaxMBPS, MaxFS, MaxBR, MaxCPB);
# MaxBR/MaxCPB in units of cpbBrVclFactor (Table A-2; cross-checked with FFmpeg libavcodec/h264_levels.c).
H264_LEVELS: dict[int, tuple[int, int, int, int]] = {
    10: (1485, 99, 64, 175), 11: (3000, 396, 192, 500), 12: (6000, 396, 384, 1000),
    13: (11880, 396, 768, 2000), 20: (11880, 396, 2000, 2000), 21: (19800, 792, 4000, 4000),
    22: (20250, 1620, 4000, 4000), 30: (40500, 1620, 10000, 10000),
    31: (108000, 3600, 14000, 14000), 32: (216000, 5120, 20000, 20000),
    40: (245760, 8192, 20000, 25000), 41: (245760, 8192, 50000, 62500),
    42: (522240, 8704, 50000, 62500), 50: (589824, 22080, 135000, 135000),
    51: (983040, 36864, 240000, 240000), 52: (2073600, 36864, 240000, 240000),
    60: (4177920, 139264, 240000, 240000), 61: (8355840, 139264, 480000, 480000),
    62: (16711680, 139264, 800000, 800000),
}
LPCM_BYTES_PER_S = 192_000  # 48 kHz, 16-bit, stereo (E0786 audio ring)

# (rate word, shift base, decoded value): boundary vectors shared by the Python tests and the
# QEMU qtest (test_qemu_imola_codec_limits.py), so both decoders follow one rule.
RATE_BOUNDARY_VECTORS: tuple[tuple[int, int, int], ...] = (
    (0x0BEBC100, 6, 50_000_000),                 # stock HD target
    (0x03D08F04, 4, 64_000_000),                 # stock HD CPB
    (0x00000000, 6, 64),
    ((0xFFFFFF << 8) | 1, 6, 1 << 31),           # largest value, still in range
    ((0xFFFFFF << 8) | 2, 6, 0xFFFFFFFF),        # 2**32: saturates
    ((0x0000FF << 8) | 15, 6, 256 << 21),        # scale 15: largest 4-bit scale
    ((0xFFFFFF << 8) | 15, 6, 0xFFFFFFFF),       # 2**45: saturates
    ((0xFFFFFF << 8) | 12, 4, 0xFFFFFFFF),
    ((0x000001 << 8) | 16, 6, 0),                # scale 16: not a 4-bit scale -> invalid (0)
    ((0x000002 << 8) | 58, 6, 0),                # shift 64 in C
    ((0x000002 << 8) | 64, 4, 0),
    ((0x000002 << 8) | 0xFF, 4, 0),
)


def nal_factor(profile_idc: int) -> int:
    """H.264 Table A-2 cpbBrNalFactor."""
    return {100: 1500, 110: 3600, 122: 4800, 244: 4800, 44: 4800}.get(profile_idc, 1200)


RATE_SCALE_MAX = 15  # H.264 bit_rate_scale / cpb_size_scale are 4-bit fields


def decode_rate(word: int, shift_base: int) -> int:
    """av-cam rate word: bits[31:8] = value_minus1, bits[7:0] = scale.

    Same rule as ``cl_rate()`` in the QEMU model: a scale above 15 is not a rate and
    decodes as 0 (invalid); the result saturates at 2**32 - 1.
    """
    scale = word & 0xFF
    if scale > RATE_SCALE_MAX:
        return 0
    return min(((word >> 8) + 1) << (shift_base + scale), 0xFFFFFFFF)


def decode_start_block(w2: bytes) -> dict:
    """Decode the ENC_START w2 block (av-cam AVC start message from +0x88)."""
    if len(w2) < 0x3C:
        raise ValueError('w2 block too short')
    u16 = lambda o: struct.unpack_from('<H', w2, o)[0]  # noqa: E731
    u32 = lambda o: struct.unpack_from('<I', w2, o)[0]  # noqa: E731
    return {
        'M': w2[0x0C], 'N': u16(0x10), 'Nd': u16(0x12), 'slices': w2[0x15], 'entropy': w2[0x16],
        'profile_idc': w2[0x17], 'level_idc': w2[0x18],
        'target_bps': decode_rate(u32(0x24), 6), 'peak_bps': decode_rate(u32(0x28), 6),
        'cpb_bits': decode_rate(u32(0x2C), 4),
        'num_units_in_tick': u16(0x36), 'time_scale': u32(0x38),
    }


def level_headroom(width: int, height: int, fps: float, level_idc: int, profile_idc: int,
                   peak_bps: int, cpb_bits: int) -> dict:
    """Load against the declared H.264 level (class B, report-only)."""
    lv = H264_LEVELS.get(level_idc)
    mbf = ((width + 15) // 16) * ((height + 15) // 16)
    out = {'mb_per_frame': mbf, 'mb_per_s': mbf * fps}
    if lv is None:
        out['level_known'] = False
        return out
    f = nal_factor(profile_idc)
    out.update(level_known=True, max_mbps=lv[0], max_fs=lv[1], max_nal_br=lv[2] * f,
               max_nal_cpb=lv[3] * f)
    out['mbps_load_pct'] = 100.0 * out['mb_per_s'] / lv[0]
    out['fs_load_pct'] = 100.0 * mbf / lv[1]
    out['br_load_pct'] = 100.0 * peak_bps / out['max_nal_br']
    out['cpb_load_pct'] = 100.0 * cpb_bits / out['max_nal_cpb']
    return out


def load_report(path: Path) -> list[dict]:
    events = []
    for line in path.read_text(encoding='utf-8').splitlines():
        line = line.strip()
        if line:
            events.append(json.loads(line))
    return events


def recordings(events: list[dict], *, with_frames: bool = True) -> list[dict]:
    """Pair each enc_start with the next enc_stop (by default only starts that produced pictures).

    av-cam sends many ENC_START commands without pictures (channel setup in live view);
    with_frames=False keeps them."""
    out: list[dict] = []
    cur: dict | None = None
    for ev in events:
        if ev.get('ev') == 'enc_start':
            cur = {'start': ev, 'stop': None}
            out.append(cur)
        elif ev.get('ev') == 'enc_stop' and cur is not None and cur['stop'] is None:
            cur['stop'] = ev
    if with_frames:
        out = [r for r in out if r['stop'] and r['stop'].get('frames')]
    return out


def mp4_track_sample_bytes(data: bytes) -> list[dict]:
    """Return per-track handler type, sample count and summed sample size (stsz).

    Every read stays inside its box: a truncated header ends the walk, and an
    ``stsz``/``hdlr`` too short for what it declares is reported as ``error`` with 0 samples.
    """
    tracks: list[dict] = []

    def walk(buf: bytes, start: int, end: int, ctx: dict | None) -> None:
        pos = start
        while pos + 8 <= end:
            size, typ = struct.unpack_from('>I4s', buf, pos)
            hdr = 8
            if size == 1:
                if pos + 16 > end:
                    return
                size = struct.unpack_from('>Q', buf, pos + 8)[0]
                hdr = 16
            elif size == 0:
                size = end - pos
            if size < hdr or pos + size > end:
                return
            body = pos + hdr
            if typ == b'trak':
                t: dict = {'handler': None, 'samples': 0, 'bytes': 0}
                tracks.append(t)
                walk(buf, body, pos + size, t)
            elif typ in (b'moov', b'mdia', b'minf', b'stbl'):
                walk(buf, body, pos + size, ctx)
            elif typ == b'hdlr' and ctx is not None:
                if body + 12 <= pos + size:
                    ctx['handler'] = buf[body + 8:body + 12].decode('latin1')
            elif typ == b'stsz' and ctx is not None:
                box_end = pos + size
                if body + 12 > box_end:
                    ctx['error'] = 'stsz header truncated'
                else:
                    fixed, count = struct.unpack_from('>II', buf, body + 4)
                    if fixed:
                        ctx['samples'], ctx['bytes'] = count, fixed * count
                    elif body + 12 + 4 * count > box_end:
                        ctx['error'] = f'stsz declares {count} entries, box holds fewer'
                    else:
                        ctx['samples'] = count
                        ctx['bytes'] = sum(struct.unpack_from(f'>{count}I', buf, body + 12))
            pos += size

    walk(data, 0, len(data), None)
    return tracks


def check_clip(rec: dict, clip: bytes) -> dict:
    """Sample-size-table check of one clip against one recording of the report.

    Reads only the video track's ``stsz`` table and the recording's requested frame rate:
    it does not read MP4 timing and does not look at the sample payloads, so a clip whose
    samples are empty but correctly sized passes (``check`` = ``stsz_sample_sizes``).
    """
    tracks = mp4_track_sample_bytes(clip)
    video = next((t for t in tracks if t['handler'] == 'vide'), None)
    stop = rec.get('stop') or {}
    start = rec['start']
    res = {'check': 'stsz_sample_sizes', 'clip_bytes': len(clip), 'tracks': tracks}
    if video is None or not stop:
        res['size_follows_bitrate'] = False
        res['reason'] = 'no video track' if video is None else 'no enc_stop event'
        return res
    fps = start['fps']
    stream_s = video['samples'] / fps if fps else 0.0
    res['video_samples'] = video['samples']
    res['video_bytes'] = video['bytes']
    res['video_stream_s'] = stream_s
    res['video_bps_in_clip'] = video['bytes'] * 8 / stream_s if stream_s else 0.0
    res['target_bps'] = start['target_bps']
    res['ratio_to_target'] = res['video_bps_in_clip'] / start['target_bps'] if start['target_bps'] else 0.0
    # The muxer stores every AU the HLE produced; allow the AUs written after the muxer stopped.
    res['size_follows_bitrate'] = 0.97 <= res['ratio_to_target'] <= 1.03
    return res


def check_clips(recs: list[dict], clips: list[tuple[str, bytes]]) -> list[dict]:
    """Check each clip against its own recording.

    Clips (in name order) and recordings with pictures (in report order) are paired one to
    one only when their counts match; otherwise no clip is checked and each result says why.
    """
    if len(recs) != len(clips):
        reason = f'{len(clips)} clips vs {len(recs)} recordings with pictures: not paired'
        return [{'path': p, 'check': 'stsz_sample_sizes', 'size_follows_bitrate': False,
                 'reason': reason} for p, _ in clips]
    return [{'path': p, 'recording': i, **check_clip(rec, data)}
            for i, (rec, (p, data)) in enumerate(zip(recs, clips))]


def summarize(events: list[dict]) -> list[dict]:
    rows = []
    for rec in recordings(events):
        s, e = rec['start'], rec['stop'] or {}
        rows.append({
            'size': f"{s['width']}x{s['height']}", 'fps': s['fps'], 'M': s['M'], 'N': s['N'],
            'Nd': s['Nd'], 'profile_idc': s['profile_idc'], 'level_idc': s['level_idc'],
            'target_bps': s['target_bps'], 'peak_bps': s['peak_bps'], 'cpb_bits': s['cpb_bits'],
            'mb_per_s': s['mb_per_s'], 'refs': s.get('refs', []), 'es_ring_s_at_peak': s.get('es_ring_s_at_peak'),
            'frames': e.get('frames'), 'es_bytes': e.get('es_bytes'), 'stream_bps': e.get('stream_bps'),
            'feed_ratio': e.get('feed_ratio'), 'virtual_fps': e.get('virtual_fps'),
        })
    return rows


def format_text(rows: list[dict]) -> str:
    lines = []
    for i, r in enumerate(rows):
        lines.append(f"recording {i}: {r['size']} @ {r['fps']:.3f} fps, M/N/Nd {r['M']}/{r['N']}/{r['Nd']}, "
                     f"profile {r['profile_idc']} level {r['level_idc'] / 10:.1f}, target/peak/CPB "
                     f"{r['target_bps'] / 1e6:.3f}/{r['peak_bps'] / 1e6:.3f}/{r['cpb_bits'] / 1e6:.3f} M, "
                     f"{r['mb_per_s']:.0f} MB/s")
        lines.append('  | reference | class | requested | reference value | load % | exceeds |')
        for ref in r['refs']:
            lines.append(f"  | {ref['name']} | {ref['class']} | {ref['requested']:.0f} {ref['unit']} | "
                         f"{ref['reference']:.0f} | {ref['load_pct']:.1f} | {'yes' if ref['exceeds'] else 'no'} |")
        if r['frames'] is not None:
            lines.append(f"  produced: {r['frames']} AUs, {r['es_bytes']} B, stream {r['stream_bps'] / 1e6:.3f} Mbit/s; "
                         f"frame feed {r['virtual_fps']:.2f}/s virtual = {r['feed_ratio']:.3f} x declared")
    return '\n'.join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument('report', type=Path)
    ap.add_argument('--clip', type=Path)
    ap.add_argument('--recording', type=int, default=-1,
                    help='index of the recording with pictures to check --clip against (default: last)')
    ap.add_argument('--json', action='store_true')
    a = ap.parse_args()
    events = load_report(a.report)
    rows = summarize(events)
    out: dict = {'recordings': rows}
    if a.clip is not None:
        recs = recordings(events)
        out['clip'] = (check_clip(recs[a.recording], a.clip.read_bytes())
                       if recs else {'error': 'no recording in report'})
    if a.json:
        print(json.dumps(out, indent=1))
    else:
        print(format_text(rows))
        if 'clip' in out:
            print(json.dumps(out['clip'], indent=1))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
