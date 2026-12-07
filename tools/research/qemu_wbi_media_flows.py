"""Headless QEMU WBI interactive playback, format, still capture, and movie recording runner (Frontier F01)."""
from __future__ import annotations

import argparse
import importlib.util
import json
import os
from pathlib import Path
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

from project_paths import PROJECT_ROOT
from tools.research.inventory import digest
from tools.research.qemu_headless_receipt import (
    BSS_SCAN_PA,
    BSS_SCAN_SIZE,
    find_sequencer_in_ram,
    find_sequencer_table_va,
)
from tools.research.qemu_media import (
    SD_DRIVE,
    SD_NODE,
    create_sdhc_fat32_image,
    encode_firmware_compliant_jpeg,
    verify_arw,
    verify_photo,
    verify_playback,
)

DEFAULT_SUBMICRO_SHA = '7dfdd07a5b9292ec20187c934663f39bc470718372d33a4d9e2a7872fbc664c2'
_REAR_PANEL_MOD = None


def _load_rear_panel():
    """Load emulators/qemu-a6400/tools/rear_panel.py without leaving sys.path mutated."""
    global _REAR_PANEL_MOD
    if _REAR_PANEL_MOD is None:
        rp_path = PROJECT_ROOT / 'emulators/qemu-a6400/tools/rear_panel.py'
        tools_dir = str(rp_path.parent)
        spec = importlib.util.spec_from_file_location('a6400_rear_panel', rp_path)
        if spec is None or spec.loader is None:
            raise RuntimeError(f'Unable to load {rp_path}')
        mod = importlib.util.module_from_spec(spec)
        added = tools_dir not in sys.path
        if added:
            sys.path.insert(0, tools_dir)
        try:
            spec.loader.exec_module(mod)
        finally:
            if added and tools_dir in sys.path:
                sys.path.remove(tools_dir)
        _REAR_PANEL_MOD = mod
    return _REAR_PANEL_MOD


def _resolve_data_dir(data_dir: Path | None) -> Path:
    """Resolve QEMU data dir from explicit arg, env vars, or packaged default."""
    if data_dir is not None:
        return data_dir.resolve()
    for var in ('A6400_QEMU_DATA_DIR', 'A6400_PACKAGED_DATA_DIR'):
        val = os.environ.get(var)
        if val:
            return Path(val).resolve()
    return (PROJECT_ROOT / 'emulators/qemu-a6400/data').resolve()


def build_high_contrast_jpeg(width: int = 640, height: int = 480) -> bytes:
    """Create a deterministic DCF/Exif baseline SOF0 4:2:2 RGB JPEG fixture."""
    from PIL import Image, ImageDraw

    img = Image.new('RGB', (width, height), (20, 40, 180))
    draw = ImageDraw.Draw(img)
    draw.rectangle((40, 40, width // 2 - 20, height - 40), fill=(240, 210, 30))
    draw.rectangle((width // 2 + 20, 40, width - 40, height // 2 - 20), fill=(230, 40, 40))
    draw.rectangle((width // 2 + 20, height // 2 + 20, width - 40, height - 40), fill=(30, 220, 90))
    return encode_firmware_compliant_jpeg(img, quality=92, model='ILCE-6400')


def validate_mp4_clip(data: bytes) -> dict:
    """Validate ISO BMFF / XAVC S MP4 top-level box framing with no trailing garbage."""
    if len(data) < 24:
        raise ValueError(f'MP4 clip too short ({len(data)} bytes)')
    boxes: list[tuple[str, int]] = []
    off = 0
    while off < len(data):
        if off + 8 > len(data):
            raise ValueError(f'Truncated trailing MP4 header at {off} ({len(data) - off} bytes left)')
        size, box_type_b = struct.unpack_from('>I4s', data, off)
        box_type = box_type_b.decode('latin1')
        min_size = 8
        if size == 1:
            if off + 16 > len(data):
                raise ValueError(f'Truncated extended MP4 box at {off}')
            size = struct.unpack_from('>Q', data, off + 8)[0]
            min_size = 16
        elif size == 0:
            size = len(data) - off
        if size < min_size or off + size > len(data):
            raise ValueError(f'Invalid MP4 box {box_type!r} size {size} at {off}')
        boxes.append((box_type, size))
        off += size
    types = [t for t, _ in boxes]
    if 'ftyp' not in types or 'moov' not in types or 'mdat' not in types:
        raise ValueError(f'MP4 missing required ftyp/moov/mdat boxes: {types}')
    return {'format': 'MP4', 'bytes': len(data), 'boxes': boxes}


def validate_avchd_mts(data: bytes) -> dict:
    """Validate 192-byte BDAV MPEG-TS packet framing for AVCHD .MTS clips."""
    if len(data) < 192 or len(data) % 192 != 0:
        raise ValueError(f'AVCHD .MTS length {len(data)} is not a positive multiple of 192 bytes')
    packets = len(data) // 192
    for idx in range(packets):
        if data[idx * 192 + 4] != 0x47:
            raise ValueError(f'Missing 0x47 MPEG-TS sync byte in BDAV packet {idx}')
    return {'format': 'AVCHD_MTS', 'bytes': len(data), 'packets': packets}


def build_wbi_env(
    *,
    run_dir: Path,
    sd_image: Path,
    sd_sha256: str,
    qmp_sock: Path,
    ser_sock: Path,
    ulogio: Path | None = None,
    qemu_dir: Path | None = None,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
    submicro_frames: Path | None = None,
    submicro_sha256: str | None = None,
    icount: bool = True,
    extra_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Build opt-in QEMU environment for F01 WBI capture/playback/movie flows."""
    qdir = qemu_dir or Path(os.environ.get('A6400_QEMU_DIR', str(Path.home() / 'sony-a6400-qemu-11.1.3')))
    ddir = _resolve_data_dir(data_dir)
    sm_path = submicro_frames or (ddir / 'submicro-frames-powered.bin')
    sm_sha = submicro_sha256 or (
        digest(sm_path) if sm_path.is_file() else DEFAULT_SUBMICRO_SHA
    )
    extra = f'-qmp unix:{qmp_sock},server=on,wait=off'
    if icount:
        extra = f'-icount shift=0,sleep=on {extra}'
    env = dict(
        os.environ,
        A6400_QEMU_DIR=str(qdir),
        RUN_DIR=str(run_dir),
        TIMEOUT='0',
        ULOGIO=str(ulogio) if ulogio is not None else '',
        SUBMICRO_FRAMES=str(sm_path),
        SUBMICRO_FRAMES_SHA=sm_sha,
        SUBMICRO_LENS_POWER='1',
        EMOUNT_LENS='none',
        SD_IMAGE=str(sd_image),
        SD_SHA256=sd_sha256,
        SD_UHS_U3='1',
        STILL_CAPTURE='1',
        LIVEVIEW_SOURCE='bars',
        ZMA1_STARTUP='1',
        ZMA1_JPEG_FILL='1',
        ZMA1_JPEG_DECODE='1',
        MOVIE_CODEC_HLE='1',
        REAR_CONTROLS='1',
        SHUTTER_EDGE_IRQ='1',
        EVSEL_LATE_US='500',
        CAMPIG_ENABLE_READBACK='1',
        SGC1_EVENT_A='1',
        WORK_DMA='1',
        DDRB_CONTROL='1',
        DFS_CONTROL='1',
        PERIPHERALS='1',
        CLKRST_MODEL='1',
        # nfc.ko otherwise sees a reader field and BUGs at nfc_event.c:319 at ~34 s (E9278, E0821).
        NFC_RFDET_IDLE='1',
        HDMI_PLUGGED='0',
        AUDIO_IO='1',
        P2S_CH1='1',
        PL330_DMA='1',
        SERIAL=f'unix:{ser_sock},server=on,wait=off',
        QEMU_EXTRA=extra,
    )
    if (ddir / 'boot-manifest.json').is_file():
        env['A6400_QEMU_DATA_DIR'] = str(ddir)
        env.pop('A6400_PACKAGED_DATA_DIR', None)
    else:
        env['A6400_PACKAGED_DATA_DIR'] = str(ddir)
        env.pop('A6400_QEMU_DATA_DIR', None)
    resolved_idt = idt_cam if idt_cam is not None else (
        ddir / 'idt_cam.bin' if (ddir / 'idt_cam.bin').is_file() else None
    )
    if resolved_idt is not None:
        env['IDT_CAM'] = str(resolved_idt)
    else:
        env.pop('IDT_CAM', None)
    if extra_env:
        env.update(extra_env)
    # Last, so neither the caller's environment nor extra_env can reopen the force probes.
    for forbidden in ('GATE_FORCE_PROBE', 'ENTRY_FORCE_PROBE'):
        env.pop(forbidden, None)
    return env


def _mbr_part1_offset(sd_image: Path) -> int:
    """Return byte offset of MBR partition 1 after validating the boot signature."""
    file_size = sd_image.stat().st_size
    with sd_image.open('rb') as f:
        mbr = f.read(512)
    if len(mbr) < 512 or mbr[510:512] != b'\x55\xaa':
        raise RuntimeError(f'Missing MBR 0x55AA boot signature in {sd_image}')
    part_type = mbr[446 + 4]
    part_lba, part_sectors = struct.unpack_from('<II', mbr, 446 + 8)
    if part_type == 0 or part_lba == 0 or part_sectors == 0:
        raise RuntimeError(f'Invalid MBR partition 1 entry in {sd_image}')
    part_offset = part_lba * 512
    part_end = (part_lba + part_sectors) * 512
    if part_offset >= file_size or part_end > file_size:
        raise RuntimeError(
            f'MBR partition 1 out of bounds ({part_offset}..{part_end} > {file_size}) in {sd_image}'
        )
    return part_offset


def export_sd_tree(sd_image: Path, dest_dir: Path) -> list[str]:
    """Export all files from MBR partition 1 of a FAT SD image into dest_dir."""
    if dest_dir.exists():
        shutil.rmtree(dest_dir)
    dest_dir.mkdir(parents=True, exist_ok=True)
    mtools_env = {**os.environ, 'MTOOLS_SKIP_CHECK': '1'}
    spec = f'{sd_image}@@{_mbr_part1_offset(sd_image)}'
    ls_res = subprocess.run(
        ['mdir', '-b', '-/', '-i', spec, '::/'],
        capture_output=True, text=True, env=mtools_env,
    )
    if ls_res.returncode != 0:
        err = ls_res.stderr
        is_empty_err = ('Cannot initialize' not in err) and (
            'No such file' in err or 'not found' in err
        )
        if not is_empty_err:
            raise RuntimeError(f'mdir failed (rc={ls_res.returncode}): {err.strip()}')
    if ls_res.stdout.strip():
        subprocess.run(
            ['mcopy', '-n', '-s', '-i', spec, '::/*', str(dest_dir)],
            check=True, capture_output=True, text=True, env=mtools_env,
        )
    return [
        p.relative_to(dest_dir).as_posix()
        for p in sorted(dest_dir.rglob('*'))
        if p.is_file()
    ]


def count_nonblack_pixels(ppm_path: Path) -> int:
    """Count non-zero RGB pixels in a binary P6 PPM screendump."""
    raw = ppm_path.read_bytes()
    tokens: list[bytes] = []
    pos = 0
    n = len(raw)
    while len(tokens) < 4:
        while pos < n and raw[pos] in b' \t\r\n':
            pos += 1
        if pos >= n:
            raise ValueError(f'Truncated PPM header in {ppm_path}')
        if raw[pos] == ord('#'):
            nl = raw.find(b'\n', pos)
            pos = n if nl < 0 else nl + 1
            continue
        start = pos
        while pos < n and raw[pos] not in b' \t\r\n#':
            pos += 1
        tokens.append(raw[start:pos])
    if tokens[0] != b'P6':
        raise ValueError(f'Expected P6 PPM in {ppm_path}, got {tokens[0]!r}')
    width, height, maxval = int(tokens[1]), int(tokens[2]), int(tokens[3])
    if width <= 0 or height <= 0 or maxval != 255:
        raise ValueError(f'Unsupported PPM geometry/maxval {width}x{height} max={maxval}')
    if pos >= n or raw[pos] not in b' \t\r\n':
        raise ValueError(f'Missing single whitespace after PPM maxval in {ppm_path}')
    px = raw[pos + 1 :]
    expected = width * height * 3
    if len(px) != expected:
        raise ValueError(f'PPM pixel payload length {len(px)} != expected {expected}')
    return sum(1 for r, g, b in zip(px[0::3], px[1::3], px[2::3]) if r | g | b)


class WbiQemuSession:
    """Manage a headless QEMU WBI session with QMP screendumps and serial capture."""

    def __init__(
        self,
        out_dir: Path,
        sd_image: Path,
        sd_sha256: str,
        ulogio: Path | None = None,
        *,
        data_dir: Path | None = None,
        idt_cam: Path | None = None,
        extra_env: dict[str, str] | None = None,
    ):
        self.out_dir = out_dir.resolve()
        self.extra_env = dict(extra_env or {})
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.sd_image = sd_image.resolve()
        self.sd_sha256 = sd_sha256
        self.ulogio = ulogio.resolve() if ulogio is not None else None
        self.data_dir = _resolve_data_dir(data_dir)
        self.idt_cam = idt_cam.resolve() if idt_cam is not None else None
        self.sock_dir: Path | None = None
        self.qmp_sock: Path | None = None
        self.ser_sock: Path | None = None
        self.proc: subprocess.Popen | None = None
        self.qmp = None
        self._stdout_f = None
        self._stderr_f = None
        self._ser: socket.socket | None = None
        self._reader_thread: threading.Thread | None = None
        self._stop_reader = threading.Event()
        self._ser_buf = bytearray()
        self._ser_lock = threading.Lock()
        self._rear_panel = None
        self._table_va, _ = find_sequencer_table_va(self.data_dir / 'av-cam.bin')

    def __enter__(self) -> 'WbiQemuSession':
        rear_panel = _load_rear_panel()
        self._rear_panel = rear_panel
        self.sock_dir = Path(tempfile.mkdtemp(prefix='a6400-f01-'))
        self.qmp_sock = self.sock_dir / 'qmp.sock'
        self.ser_sock = self.sock_dir / 'ser.sock'

        env = build_wbi_env(
            run_dir=self.out_dir / 'qemu-run',
            sd_image=self.sd_image,
            sd_sha256=self.sd_sha256,
            qmp_sock=self.qmp_sock,
            ser_sock=self.ser_sock,
            ulogio=self.ulogio,
            data_dir=self.data_dir,
            idt_cam=self.idt_cam,
            extra_env=self.extra_env,
        )
        try:
            self._stdout_f = open(self.out_dir / 'stdout.log', 'wb')
            self._stderr_f = open(self.out_dir / 'stderr.log', 'wb')
            self.proc = subprocess.Popen(
                ['bash', str(PROJECT_ROOT / 'emulators/qemu-a6400/run.sh')],
                env=env,
                stdout=self._stdout_f,
                stderr=self._stderr_f,
                start_new_session=True,
            )
            self.qmp = rear_panel.Qmp(self.qmp_sock, self.proc)
            self.qmp.socket.settimeout(30.0)
            ser = self._connect_unix(self.ser_sock)
            ser.settimeout(0.2)
            self._ser = ser
        except Exception:
            self.__exit__(None, None, None)
            raise

        def _reader() -> None:
            try:
                while not self._stop_reader.is_set():
                    try:
                        chunk = ser.recv(65536)
                    except TimeoutError:
                        continue
                    except OSError:
                        break
                    if not chunk:
                        break
                    with self._ser_lock:
                        self._ser_buf.extend(chunk)
            finally:
                ser.close()

        self._reader_thread = threading.Thread(target=_reader, daemon=True)
        self._reader_thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self._stop_reader.set()
        quit_sent = False
        if self.qmp is not None:
            try:
                self.qmp.command('quit')
                quit_sent = True
            except Exception:
                pass
            try:
                self.qmp.close()
            except Exception:
                pass
        if self.proc is not None:
            if self.proc.poll() is None:
                if not quit_sent:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGTERM)
                    except OSError:
                        self.proc.terminate()
                try:
                    self.proc.wait(timeout=10 if quit_sent else 3)
                except subprocess.TimeoutExpired:
                    try:
                        os.killpg(os.getpgid(self.proc.pid), signal.SIGKILL)
                    except OSError:
                        self.proc.kill()
                    self.proc.wait()
        if self._reader_thread is not None:
            self._reader_thread.join(timeout=2.0)
        elif self._ser is not None:
            try:
                self._ser.close()
            except OSError:
                pass
        if self._stdout_f is not None:
            self._stdout_f.close()
        if self._stderr_f is not None:
            self._stderr_f.close()
        with self._ser_lock:
            (self.out_dir / 'serial.log').write_bytes(bytes(self._ser_buf))
        if self.sock_dir is not None:
            shutil.rmtree(self.sock_dir, ignore_errors=True)

    def _connect_unix(self, path: Path, timeout: float = 25.0) -> socket.socket:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if path.exists():
                s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    s.connect(str(path))
                    return s
                except OSError:
                    s.close()
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early with rc={self.proc.returncode}')
            time.sleep(0.1)
        raise TimeoutError(f'Timed out waiting for {path}')

    def wait_serial(self, marker: bytes, timeout_s: float = 20.0) -> bool:
        """Poll the captured serial buffer until marker appears or timeout expires."""
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            with self._ser_lock:
                if marker in self._ser_buf:
                    return True
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early with rc={self.proc.returncode}')
            time.sleep(0.25)
        return False

    def screendump(self, tag: str) -> tuple[Path, int]:
        ppm = self.out_dir / f'{tag}.ppm'
        self.qmp.command('screendump', filename=str(ppm), device='vph', head=0)
        return ppm, count_nonblack_pixels(ppm)

    def read_sequencer(self) -> dict | None:
        dump = self.sock_dir / 'bss.bin'
        self.qmp.command('pmemsave', val=BSS_SCAN_PA, size=BSS_SCAN_SIZE, filename=str(dump))
        return find_sequencer_in_ram(dump.read_bytes(), self._table_va)

    def wait_liveview(self, max_steps: int = 30, step_sec: float = 5.0) -> dict:
        for step in range(max_steps):
            if self.proc is not None and self.proc.poll() is not None:
                raise RuntimeError(f'QEMU exited early during boot with rc={self.proc.returncode}')
            time.sleep(step_sec)
            elapsed = round((step + 1) * step_sec)
            _, nb = self.screendump(f'boot_{elapsed:03d}s')
            if nb >= 1000 and step >= 4:
                seq = self.read_sequencer()
                if seq is not None and seq.get('step', 0) >= 42:
                    return {'boot_wall_s': (step + 1) * step_sec, 'nonblack': nb, 'sequencer': seq}
        raise TimeoutError('Timed out waiting for WBI liveview + av-cam step 42')

    def press(self, key: str, settle_s: float = 2.0) -> None:
        self._rear_panel.press_control(self.qmp, key)
        if settle_s > 0:
            time.sleep(settle_s)

    def hold_shutter(self, half_s: float = 1.5, full_s: float = 1.5, settle_s: float = 6.0) -> None:
        """Drive physical two-stage shutter: S1 down -> S2 down -> S2 up -> S1 up."""
        def _ev(qcode: str, down: bool) -> None:
            self.qmp.command(
                'input-send-event',
                events=[{'type': 'key', 'data': {'key': {'type': 'qcode', 'data': qcode}, 'down': down}}],
            )
        _ev('s', True)
        time.sleep(half_s)
        _ev('spc', True)
        time.sleep(full_s)
        _ev('spc', False)
        _ev('s', False)
        if settle_s > 0:
            time.sleep(settle_s)

    def _sd_qdev(self) -> str:
        drives = [d for d in self.qmp.command('query-block') if d.get('device') == SD_DRIVE]
        if len(drives) != 1 or not drives[0].get('qdev'):
            raise RuntimeError(f'Expected single {SD_DRIVE} drive, got {drives}')
        return drives[0]['qdev']

    def insert_sd(self, settle_s: float = 4.0, *, wait_mount_s: float = 20.0) -> bool:
        """Hot-insert SD medium over QMP and wait for MMCD_IOCTL_MOUNT completion."""
        self.qmp.command('blockdev-insert-medium', id=self._sd_qdev(), **{'node-name': SD_NODE})
        mounted = self.wait_serial(b'MMCD_IOCTL_MOUNT] END', timeout_s=wait_mount_s)
        if settle_s > 0:
            time.sleep(settle_s)
        return mounted

    def _assert_alive(self, where: str) -> None:
        if self.proc is not None and self.proc.poll() is not None:
            raise RuntimeError(
                f'QEMU exited early (rc={self.proc.returncode}) during {where}'
            )

    def wait_model_repair(self, timeout_s: float = 45.0, step_s: float = 1.5) -> dict:
        """Poll until post-insert ModelRepair finishes and liveview returns."""
        deadline = time.monotonic() + timeout_s
        idx = 0
        saw_low = False
        osd_polls = 0
        while time.monotonic() < deadline:
            time.sleep(step_s)
            self._assert_alive('wait_model_repair')
            idx += 1
            _, nb = self.screendump(f'repair_{idx:02d}')
            if nb < 100000:
                saw_low = True
                if 13000 <= nb <= 17000 and idx >= 24:
                    osd_polls += 1
                    if osd_polls >= 4:
                        return {'nonblack': nb, 'poll': idx}
                else:
                    osd_polls = 0
            elif saw_low and nb >= 200000:
                return {'nonblack': nb, 'poll': idx}
        raise TimeoutError('Timed out waiting for post-insert ModelRepair liveview return')

    def eject_sd(self, settle_s: float = 1.0) -> None:
        self.qmp.command('blockdev-remove-medium', id=self._sd_qdev())
        time.sleep(settle_s)


def run_playback_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify stock WBI playback of a seeded high-contrast JPEG on 4 GiB FAT32 SDHC."""
    out_dir.mkdir(parents=True, exist_ok=True)
    fixture_jpg = out_dir / 'fixture.jpg'
    jpg_bytes = build_high_contrast_jpeg()
    fixture_jpg.write_bytes(jpg_bytes)
    sd_img = out_dir / 'sd_playback.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(
        sd_img, size_gib=4, files={'DCIM/100MSDCF/DSC00001.JPG': jpg_bytes},
    )
    with WbiQemuSession(out_dir, sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam) as sess:
        boot = sess.wait_liveview()
        sess.press('play', settle_s=4.0)
        empty_ppm, empty_nb = sess.screendump('play_empty')
        sess.press('play', settle_s=3.0)
        sess.screendump('back_to_liveview')
        sess.insert_sd(settle_s=0.0)
        sess.wait_model_repair(timeout_s=60.0)
        time.sleep(6.0)
        sess.screendump('after_sd_insert')
        sess.press('play', settle_s=6.0)
        inserted_ppm, inserted_nb = sess.screendump('play_inserted_1')
        if inserted_nb < 20000:
            # Externally seeded cards have no AVF_INFO DB entry, so Play opens Date View;
            # switch View Mode sidebar to Folder View (Still) and open the image.
            sess.press('exposure', settle_s=1.5)
            sess.press('center', settle_s=3.0)
            sess.press('iso', settle_s=2.0)
            sess.press('center', settle_s=5.0)
            inserted_ppm, inserted_nb = sess.screendump('play_folder_open')
            if inserted_nb < 200000:
                sess.press('center', settle_s=5.0)
                inserted_ppm, inserted_nb = sess.screendump('play_inserted_2')
        for idx in range(3, 6):
            if inserted_nb >= 200000:
                break
            time.sleep(3.0)
            inserted_ppm, inserted_nb = sess.screendump(f'play_inserted_{idx}')
        sess.eject_sd()
    verification = verify_playback(
        fixture_jpg, empty_ppm, inserted_ppm, image_box=(20, 0, 620, 480)
    )
    receipt = {
        'flow': 'playback',
        'boot': boot,
        'empty_nonblack': empty_nb,
        'inserted_nonblack': inserted_nb,
        'verification': verification,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def set_file_format_raw_jpeg(sess: WbiQemuSession) -> dict[str, int]:
    """Navigate MENU -> Camera1 (1/14) -> File Format -> RAW & JPEG and exit."""
    sess.press('menu', settle_s=2.5)
    _, nb_open = sess.screendump('menu_open')
    if nb_open >= 150000:
        sess.press('menu', settle_s=2.5)
        _, nb_open = sess.screendump('menu_open_retry')
    if nb_open >= 150000:
        raise RuntimeError(f'Menu did not open cleanly (nonblack={nb_open})')
    sess.press('center', settle_s=2.0)
    _, nb_ff = sess.screendump('menu_file_format')
    if nb_ff >= 150000:
        raise RuntimeError(f'File Format submenu did not open cleanly (nonblack={nb_ff})')
    sess.press('disp', settle_s=1.2)
    sess.press('center', settle_s=2.0)
    sess.press('menu', settle_s=5.0)
    _, nb_exit = sess.screendump('menu_exit')
    if nb_exit < 200000:
        sess.press('menu', settle_s=4.0)
        _, nb_exit = sess.screendump('menu_exit_retry')
    if nb_exit < 200000:
        raise RuntimeError(f'Liveview did not return after menu exit (nonblack={nb_exit})')
    return {
        'menu_open_nonblack': nb_open,
        'menu_file_format_nonblack': nb_ff,
        'menu_exit_nonblack': nb_exit,
    }


def run_capture_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    verify_reopen: bool = True,
    file_format: str = 'jpeg',
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify two-stage shutter still capture -> DCIM JPEG/ARW -> optional reopen."""
    if file_format not in ('jpeg', 'raw+jpeg'):
        raise ValueError(f'Unsupported file_format={file_format!r}')
    out_dir.mkdir(parents=True, exist_ok=True)
    sd_img = out_dir / 'sd_capture.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(sd_img, size_gib=4)
    before_dir = out_dir / 'export_before'
    after_dir = out_dir / 'export_after'
    reopen_dir = out_dir / 'export_reopened'
    export_sd_tree(sd_img, before_dir)

    with WbiQemuSession(out_dir / 'run1', sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam) as sess:
        boot = sess.wait_liveview()
        sess.insert_sd(settle_s=0.0)
        sess.wait_model_repair(timeout_s=60.0)
        time.sleep(6.0)
        menu_nav = None
        if file_format == 'raw+jpeg':
            menu_nav = set_file_format_raw_jpeg(sess)
        sess.screendump('before_shutter')
        sess.hold_shutter(half_s=1.5, full_s=1.5, settle_s=20.0)
        after_nb = 0
        after_polls = 0
        after_frame = 'after_shutter'
        for idx in range(10):
            after_polls = idx + 1
            after_frame = 'after_shutter' if idx == 0 else f'after_shutter_{idx}'
            _, after_nb = sess.screendump(after_frame)
            if after_nb >= 200000:
                time.sleep(2.0)
                break
            time.sleep(2.0)
        sess.eject_sd()

    after_files = export_sd_tree(sd_img, after_dir)
    reopened_arg = None
    reopen_boot = None
    playback_check = None
    arw_check = None
    if verify_reopen:
        sha_after = digest(sd_img)
        with WbiQemuSession(
            out_dir / 'run2_reopen', sd_img, sha_after, ulogio, data_dir=data_dir, idt_cam=idt_cam
        ) as sess2:
            reopen_boot = sess2.wait_liveview()
            sess2.press('play', settle_s=4.0)
            empty_ppm, _ = sess2.screendump('play_empty')
            sess2.press('play', settle_s=3.0)
            sess2.insert_sd(settle_s=0.0)
            try:
                sess2.wait_model_repair(timeout_s=24.0)
            except TimeoutError:
                pass
            time.sleep(3.0)
            sess2.press('play', settle_s=6.0)
            reopen_ppm, reopen_nb = sess2.screendump('reopen_playback')
            for idx in range(2, 6):
                if reopen_nb >= 20000:
                    break
                time.sleep(3.0)
                reopen_ppm, reopen_nb = sess2.screendump(f'reopen_playback_{idx}')
            sess2.eject_sd()
        export_sd_tree(sd_img, reopen_dir)
        reopened_arg = reopen_dir
        photo_check = verify_photo(before_dir, after_dir, reopened=reopened_arg)
        if file_format == 'raw+jpeg':
            arw_check = verify_arw(before_dir, after_dir, reopened=reopened_arg)
        captured_jpg = after_dir / photo_check['path']
        playback_check = verify_playback(
            captured_jpg, empty_ppm, reopen_ppm, image_box=(0, 0, 622, 480)
        )
    else:
        photo_check = verify_photo(before_dir, after_dir, reopened=reopened_arg)
        if file_format == 'raw+jpeg':
            arw_check = verify_arw(before_dir, after_dir, reopened=reopened_arg)

    receipt = {
        'flow': 'capture-raw-jpeg' if file_format == 'raw+jpeg' else 'capture',
        'file_format': file_format,
        'menu_navigation': menu_nav,
        'after_shutter_nonblack': after_nb,
        'after_shutter_polls': after_polls,
        'after_shutter_frame': after_frame,
        'boot': boot,
        'reopen_boot': reopen_boot,
        'after_files': after_files,
        'photo_verification': photo_check,
        'arw_verification': arw_check,
        'playback_verification': playback_check,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def verify_format_result(
    files: list[str],
    sha_before: str,
    sha_after: str,
    done_reason: str,
) -> dict:
    """Validate that in-camera SD format wiped sentinel files and wrote Sony DB files."""
    if done_reason == 'timeout':
        raise RuntimeError('Format did not return to Setup5 or stabilize before timeout')
    if 'DCIM/100MSDCF/SENTINEL.JPG' in files:
        raise RuntimeError(f'SENTINEL.JPG survived Format; exported files={files}')
    if sha_after == sha_before:
        raise RuntimeError('SD image SHA-256 did not change after Format')
    avf_files = [f for f in files if f.startswith('AVF_INFO/')]
    priv_files = [f for f in files if f.startswith('PRIVATE/')]
    if not avf_files or not priv_files:
        raise RuntimeError(f'Missing Sony DB directories after Format; exported files={files}')
    return {
        'sentinel_present': False,
        'file_count': len(files),
        'avf_info_files': len(avf_files),
        'private_files': len(priv_files),
    }


def run_format_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
) -> dict:
    """Verify stock WBI Setup5 -> Format wipes seeded sentinel and creates Sony DB."""
    from PIL import Image, ImageChops

    def _mae_rgb(im1: Image.Image, im2: Image.Image) -> float:
        if im1.size != im2.size:
            return 999.0
        diff = ImageChops.difference(im1, im2).tobytes()
        return (sum(diff) / len(diff)) if diff else 999.0

    out_dir.mkdir(parents=True, exist_ok=True)
    sd_img = out_dir / 'sd_format.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(
        sd_img, size_gib=4, files={'DCIM/100MSDCF/SENTINEL.JPG': b'sentinel-bytes'},
    )
    sha_before = digest(sd_img)

    with WbiQemuSession(
        out_dir / 'run', sd_img, sha_before, ulogio, data_dir=data_dir, idt_cam=idt_cam
    ) as sess:
        boot = sess.wait_liveview()
        sess.insert_sd(settle_s=0.0)
        sess.wait_model_repair(timeout_s=60.0)
        time.sleep(6.0)

        sess.press('menu', settle_s=2.5)
        sess.press('disp', settle_s=2.0)
        for _ in range(4):
            sess.press('iso', settle_s=1.2)
        sess.press('exposure', settle_s=1.2)
        for _ in range(4):
            sess.press('iso', settle_s=1.2)
        sess.press('disp', settle_s=1.2)
        sess.press('center', settle_s=2.5)
        setup5_ppm, setup5_nb = sess.screendump('setup5_menu')
        with Image.open(setup5_ppm) as raw_im:
            setup5_im = raw_im.convert('RGB')

        sess.press('disp', settle_s=1.2)
        sess.press('center', settle_s=2.5)
        sess.screendump('fmt_dialog')
        sess.press('disp', settle_s=2.0)
        sess.screendump('fmt_enter')
        sess.press('center', settle_s=3.0)
        _, started_nb = sess.screendump('fmt_started')

        prev_im = None
        stable_count = 0
        saw_formatting = started_nb < 50000
        done_reason = 'timeout'
        t0 = time.monotonic()
        for _ in range(48):
            time.sleep(5.0)
            sess._assert_alive('run_format_flow')
            elapsed = int(round(time.monotonic() - t0))
            ppm, nb = sess.screendump(f'fmt_poll_{elapsed:03d}s')
            with Image.open(ppm) as raw_poll:
                im = raw_poll.convert('RGB')
            if nb < 50000:
                saw_formatting = True
            if saw_formatting and _mae_rgb(im, setup5_im) < 12.0:
                done_reason = f'returned_to_setup5_at_{elapsed}s'
                break
            diff_prev = _mae_rgb(im, prev_im) if prev_im is not None else 999.0
            if saw_formatting and nb >= 60000 and diff_prev < 0.5:
                stable_count += 1
                if stable_count >= 2:
                    done_reason = f'menu_stabilized_at_{elapsed}s'
                    break
            else:
                stable_count = 0
            prev_im = im

        time.sleep(3.0)
        _, final_nb = sess.screendump('fmt_final')
        sess.eject_sd(settle_s=2.0)

    files = export_sd_tree(sd_img, out_dir / 'export_after')
    sha_after = digest(sd_img)
    verification = verify_format_result(files, sha_before, sha_after, done_reason)
    receipt = {
        'flow': 'format',
        'boot': boot,
        'done_reason': done_reason,
        'setup5_nonblack': setup5_nb,
        'started_nonblack': started_nb,
        'final_nonblack': final_nb,
        'sha_before': sha_before,
        'sha_after': sha_after,
        'files': files,
        'verification': verification,
    }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def run_movie_flow(
    out_dir: Path,
    ulogio: Path | None,
    *,
    record_s: float = 15.0,
    stop_settle_s: float = 20.0,
    data_dir: Path | None = None,
    idt_cam: Path | None = None,
    codec_limits: bool = False,
) -> dict:
    """Verify stock WBI movie start/stop recording on UHS-I U3 SDHC.

    codec_limits=True opts in to the IMOLA codec-limits measurement layer (CODEC_LIMITS=1):
    the report is written to OUT/codec-report.jsonl and every clip is checked against it.
    """
    out_dir.mkdir(parents=True, exist_ok=True)
    sd_img = out_dir / 'sd_movie.img'
    sd_img.unlink(missing_ok=True)
    create_sdhc_fat32_image(sd_img, size_gib=4)
    export_dir = out_dir / 'export_movie'

    report_path = (out_dir / 'codec-report.jsonl').resolve()
    extra_env = None
    if codec_limits:
        report_path.unlink(missing_ok=True)
        extra_env = {'CODEC_LIMITS': '1', 'CODEC_REPORT': str(report_path)}
    with WbiQemuSession(out_dir / 'run', sd_img, digest(sd_img), ulogio, data_dir=data_dir, idt_cam=idt_cam,
                        extra_env=extra_env) as sess:
        boot = sess.wait_liveview()
        sess.insert_sd(settle_s=0.0)
        sess.wait_model_repair(timeout_s=60.0)
        time.sleep(8.0)
        sess.press('movie', settle_s=record_s)
        _, rec_nb = sess.screendump('movie_recording')
        sess.press('movie', settle_s=stop_settle_s)
        _, stop_nb = sess.screendump('movie_stopped')
        sess.eject_sd()

    files = export_sd_tree(sd_img, export_dir)
    clips: list[dict] = []
    for p in sorted(export_dir.rglob('*')):
        if not p.is_file():
            continue
        suf = p.suffix.lower()
        if suf == '.mp4':
            clips.append({'path': p.relative_to(export_dir).as_posix(), **validate_mp4_clip(p.read_bytes())})
        elif suf == '.mts':
            clips.append({'path': p.relative_to(export_dir).as_posix(), **validate_avchd_mts(p.read_bytes())})
    if not clips:
        raise RuntimeError(f'No .MP4 or .MTS clip created on SD card; exported files={files}')
    receipt = {
        'flow': 'movie',
        'boot': boot,
        'recording_nonblack': rec_nb,
        'stopped_nonblack': stop_nb,
        'files': files,
        'clips': clips,
    }
    if codec_limits:
        from tools.research import qemu_codec_report as ccr
        events = ccr.load_report(report_path) if report_path.is_file() else []
        recs = ccr.recordings(events)
        receipt['codec_limits'] = {
            'report': str(report_path),
            'recordings': ccr.summarize(events),
            # stsz sample-size-table check, each clip against its own recording
            'clip_checks': ccr.check_clips(recs, [
                (c['path'], (export_dir / c['path']).read_bytes())
                for c in sorted(clips, key=lambda c: c['path']) if c['path'].lower().endswith('.mp4')
            ]),
        }
    (out_dir / 'receipt.json').write_text(json.dumps(receipt, indent=2), encoding='utf-8')
    return receipt


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        'flow',
        choices=('playback', 'format', 'capture', 'capture-raw-jpeg', 'capture-raw', 'movie', 'all'),
        help='Flow to run (capture-raw is a backwards-compatible alias for capture-raw-jpeg)',
    )
    parser.add_argument('--out-dir', type=Path, required=True)
    parser.add_argument('--ulogio', type=Path, default=None)
    parser.add_argument('--data-dir', type=Path, default=None)
    parser.add_argument('--idt-cam', type=Path, default=None)
    parser.add_argument('--verify-reopen', action='store_true')
    parser.add_argument('--file-format', choices=('jpeg', 'raw+jpeg'), default='jpeg')
    parser.add_argument('--codec-limits', action='store_true',
                        help='movie: opt-in IMOLA codec-limits measurement layer (CODEC_LIMITS=1)')
    args = parser.parse_args()

    kw = {'data_dir': args.data_dir, 'idt_cam': args.idt_cam}
    if args.flow == 'playback':
        res = run_playback_flow(args.out_dir, args.ulogio, **kw)
    elif args.flow == 'format':
        res = run_format_flow(args.out_dir, args.ulogio, **kw)
    elif args.flow in ('capture', 'capture-raw', 'capture-raw-jpeg'):
        fmt = 'raw+jpeg' if args.flow in ('capture-raw', 'capture-raw-jpeg') else args.file_format
        res = run_capture_flow(
            args.out_dir, args.ulogio, verify_reopen=args.verify_reopen, file_format=fmt, **kw
        )
    elif args.flow == 'movie':
        res = run_movie_flow(args.out_dir, args.ulogio, codec_limits=args.codec_limits, **kw)
    else:
        res = {
            'playback': run_playback_flow(args.out_dir / 'playback', args.ulogio, **kw),
            'format': run_format_flow(args.out_dir / 'format', args.ulogio, **kw),
            'capture': run_capture_flow(
                args.out_dir / 'capture',
                args.ulogio,
                verify_reopen=args.verify_reopen,
                file_format=args.file_format,
                **kw,
            ),
            'movie': run_movie_flow(args.out_dir / 'movie', args.ulogio, **kw),
        }
    print(json.dumps(res, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
