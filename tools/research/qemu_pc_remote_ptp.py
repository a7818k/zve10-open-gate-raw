"""Stock PC Remote (PTP) over the QEMU sony-a6400 virtual USB host, on packaged ILCE-6400 2.00 inputs.

One bounded run of the original firmware (E0818):

1. cold boot with the F01 packaged-input profile (`qemu_wbi_media_flows.build_wbi_env`), the
   body's own `sabin/idt_cam.bin` (IDT_CAM, required), NFC_RFDET_IDLE=1, no SD card, and the
   `cxd90045-dwc3` strict EP0/bulk model on a host socket;
2. the stock menu, driven with rear keys only: Network > Ctrl w/ Smartphone > Off (USB Connection
   is greyed out while it is On), then Setup > USB Connection > PC Remote; a screendump at each
   checkpoint;
3. VBUS, then the guest's own DWC3 RUN;
4. host side: CONN, enumeration (054C:0CAA still-image interface required), GetDeviceInfo,
   OpenSession, SDIOConnect 1/2, GetExtDeviceInfo (0x9202), SDIOConnect 3, GetAllDevicePropData
   (0x9209), a wait for the camera's live-view status 0xD221 = 1, SetControlDeviceA (0x9205) on one
   property with a 0x9209 read-back, GetObject(0xFFFFC002) and one interrupt-endpoint read;
5. optionally (E0820), SetControlDeviceB (0x9207) calls given with `--control CODE:VALUE`, in order,
   each with a 2-byte UINT16 payload, followed by a screendump and the 0x9209 properties that changed.
   The response is recorded but proves nothing: the camera answers 0x2001 to every 0x9207 call.

Nothing is answered for the guest: every byte checked came from the original firmware through the
DWC3 model. No firmware byte, setting file or readiness flag is patched. Run on Linux from the
repository root (the packaged inputs: `python -m tools.research.qemu_packaged_inputs`):

    python3 -m tools.research.qemu_pc_remote_ptp --qemu-dir ~/sony-a6400-qemu-11.1.3 \
        --data-dir ~/a6400-data --ulogio ULOGIO.bin --report-dir artifacts/qemu-a6400/pc-remote-1
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import socket
import struct
import subprocess
import tempfile
import time
from pathlib import Path

from project_paths import PROJECT_ROOT
from tools.research.inventory import digest
from tools.research.qemu_ep0_host import Ep0Host
from tools.research.qemu_headless_receipt import (
    BSS_SCAN_PA, BSS_SCAN_SIZE, find_sequencer_in_ram, find_sequencer_table_va)
from tools.research.qemu_ptp_device_info import parse_device_info, still_image_endpoints
from tools.research.qemu_wbi_media_flows import _load_rear_panel, build_wbi_env, count_nonblack_pixels
from tools.research.sony_ptp_controls import FORMATS, parse_properties

IDT_CAM_SHA256 = 'd21e2c0b6b87f49f70ccf451781093037db8093b5a378587ec0029a16dcaef92'
DWC3_REGISTERS = {'GCTL': 0xF020C110, 'GEVNTCOUNT0': 0xF020C40C, 'DCFG': 0xF020C700,
                  'DCTL': 0xF020C704, 'DEVTEN': 0xF020C708, 'DSTS': 0xF020C70C,
                  'DALEPENA': 0xF020C720}
DCTL_RUN = 1 << 31
PTP_HEADER = struct.Struct('<IHHI')
PTP_COMMAND, PTP_DATA, PTP_RESPONSE = 1, 2, 3
PTP_OK = 0x2001
MAX_CONTAINER = 4 * 1024 * 1024
LIVE_VIEW_STATUS = 0xD221
LIVE_VIEW_OBJECT = 0xFFFFC002
WHITE_BALANCE = 0x5005
SET_CONTROL_DEVICE_B = 0x9207

# Rear d-pad and buttons as rear_panel control names; one press = 180 ms hold.
UP, DOWN, LEFT, RIGHT, CENTER, MENU = 'disp', 'exposure', 'drive', 'iso', 'center', 'menu'
# Menu path from a fresh packaged-input boot (menu opens on Camera1 > Quality/Image Size1).
# Each tuple: checkpoint tag, keys; a screendump is taken after the last key of each tuple.
MENU_STEPS = (
    ('network1', (MENU, UP, RIGHT, RIGHT, DOWN)),
    ('smartphone-row', (DOWN, DOWN, DOWN)),
    ('smartphone-popup', (CENTER, CENTER)),
    ('smartphone-off', (DOWN, CENTER)),
    ('setup4', (MENU, UP, UP, UP, UP, RIGHT, RIGHT, DOWN, RIGHT, RIGHT, RIGHT)),
    ('usb-popup', (DOWN, DOWN, DOWN, CENTER)),
    ('usb-pc-remote', (DOWN, DOWN, DOWN, CENTER)),
    ('shooting', (MENU,)),
)


class SlowHost(Ep0Host):
    """The guest runs at a fraction of real time: give each token a long, deadline-bounded budget."""

    def __init__(self, channel, *, deadline, retries):
        super().__init__(channel, deadline=deadline)
        self.retries = retries

    def token(self, line, prefix, *, retries=100):
        return super().token(line, prefix, retries=max(retries, self.retries))


class PtpSession:
    """ISO 15740 bulk containers on the enumerated still-image endpoints; every byte is the guest's."""

    def __init__(self, host, out_ep, in_ep, packet=512):
        self.host, self.out_ep, self.in_ep, self.packet = host, out_ep, in_ep, packet
        self.tid = 0
        self.log = []

    def _container(self):
        raw = bytearray(self.host.bulk_in(self.in_ep))
        if len(raw) < PTP_HEADER.size:
            raise ValueError('Truncated PTP container header')
        length, kind, code, tid = PTP_HEADER.unpack_from(raw)
        if not PTP_HEADER.size <= length <= MAX_CONTAINER:
            raise ValueError(f'PTP container length out of bounds: {length}')
        while len(raw) < length:
            chunk = self.host.bulk_in(self.in_ep)
            if not chunk or len(chunk) > length - len(raw):
                raise ValueError('Truncated or coalesced PTP container')
            raw.extend(chunk)
        if len(raw) != length:
            raise ValueError('PTP container longer than its header')
        return kind, code, tid, bytes(raw[PTP_HEADER.size:])

    def transact(self, code, params=(), data_out=None):
        tid = self.tid
        self.host.bulk_out(self.out_ep, PTP_HEADER.pack(PTP_HEADER.size + 4 * len(params),
                                                        PTP_COMMAND, code, tid)
                           + b''.join(struct.pack('<I', p) for p in params))
        if data_out is not None:
            blob = PTP_HEADER.pack(PTP_HEADER.size + len(data_out), PTP_DATA, code, tid) + data_out
            self.host.bulk_out_transfer(self.out_ep, blob, max_packet=self.packet,
                                        send_zlp=len(blob) % self.packet == 0)
        data = None
        kind, rcode, rtid, payload = self._container()
        if kind == PTP_DATA:
            if rcode != code or rtid != tid:
                raise ValueError('PTP data phase does not match the command')
            data = payload
            kind, rcode, rtid, payload = self._container()
        if kind != PTP_RESPONSE or rtid != tid:
            raise ValueError(f'Expected the PTP response of transaction {tid}')
        self.log.append({'op': f'{code:#06x}', 'params': [f'{p:#x}' for p in params], 'tid': tid,
                         'response': f'{rcode:#06x}',
                         'data_bytes': None if data is None else len(data),
                         'data_sha256': None if data is None else hashlib.sha256(data).hexdigest()})
        self.tid += 1
        return rcode, data


def device_operations(payload):
    """Operation codes of a DeviceInfo dataset (after the standard header fields and description)."""
    length = payload[8]
    offset = 9 + 2 * length + 2
    count = struct.unpack_from('<I', payload, offset)[0]
    return [code for (code,) in struct.iter_unpack('<H', payload[offset + 4:offset + 4 + 2 * count])]


def sony_ext_info(payload):
    """0x9202 data: u16 version, u16 property codes, u16 control codes (libgphoto2 layout)."""
    counts = []
    offset = 2
    for _ in range(2):
        if offset + 4 > len(payload):
            break
        count = struct.unpack_from('<I', payload, offset)[0]
        counts.append(count)
        offset += 4 + 2 * count
    if offset != len(payload) or not counts:
        raise ValueError('Malformed Sony GetExtDeviceInfo dataset')
    return {'version': struct.unpack_from('<H', payload)[0], 'properties': counts[0],
            'controls': counts[1] if len(counts) > 1 else 0}


def ptp_ladder(ptp, *, white_balance, wait_polls, poll_delay, readback_polls):
    """Run the Sony PC Remote sequence; return a JSON-safe record and the raw 0x9209 datasets."""
    result = {}
    rc, data = ptp.transact(0x1001)
    result['GetDeviceInfo'] = {'response': f'{rc:#06x}'}
    if rc != PTP_OK or data is None:
        return result
    result['GetDeviceInfo'].update(parse_device_info(data), data_bytes=len(data),
                                   operations=[f'{op:#06x}' for op in device_operations(data)])
    rc, _ = ptp.transact(0x1002, (1,))
    result['OpenSession'] = f'{rc:#06x}'
    if rc != PTP_OK:
        return result
    ptp.tid = 1
    for name, code, params in (('SDIOConnect1', 0x9201, (1, 0, 0)), ('SDIOConnect2', 0x9201, (2, 0, 0)),
                               ('GetExtDeviceInfo', 0x9202, (0xC8,)), ('SDIOConnect3', 0x9201, (3, 0, 0))):
        rc, data = ptp.transact(code, params)
        result[name] = {'response': f'{rc:#06x}'}
        if name == 'GetExtDeviceInfo' and rc == PTP_OK and data:
            result[name].update(sony_ext_info(data))
        if rc != PTP_OK:
            return result

    def all_props():
        rc, data = ptp.transact(0x9209)
        if rc != PTP_OK or data is None:
            raise ValueError(f'GetAllDevicePropData returned {rc:#06x}')
        return data, parse_properties(data)

    data, props = all_props()
    result['GetAllDevicePropData'] = {'response': '0x2001', 'data_bytes': len(data), 'count': len(props)}
    # The camera fills its property cache after the session opens: wait (bounded) for the live-view
    # status before using the live-view object; nothing is set on the guest's behalf meanwhile.
    for poll in range(wait_polls):
        if props.get(LIVE_VIEW_STATUS, {}).get('current') == 1:
            break
        time.sleep(poll_delay)
        data, props = all_props()
    result['live_view_status'] = {'polls': poll + 1, 'current': props.get(LIVE_VIEW_STATUS, {}).get('current')}
    wb = props.get(WHITE_BALANCE)
    if wb is None or wb['datatype'] not in FORMATS:
        raise ValueError('White balance 0x5005 is not a scalar property in 0x9209')
    if wb['values'] and white_balance not in wb['values']:
        raise ValueError(f'White balance value {white_balance:#x} is not offered by the camera')
    record = {'before': wb['current'], 'requested': white_balance, 'access': wb['access'],
              'enabled': wb['enabled']}
    rc, _ = ptp.transact(0x9205, (WHITE_BALANCE,),
                         data_out=struct.pack('<' + FORMATS[wb['datatype']], white_balance))
    record['response'] = f'{rc:#06x}'
    for poll in range(readback_polls):
        time.sleep(poll_delay)
        _, props = all_props()
        record['after'] = props[WHITE_BALANCE]['current']
        record['readback_polls'] = poll + 1
        if record['after'] == white_balance:
            break
    result['SetControlDeviceA_white_balance'] = record
    rc, data = ptp.transact(0x1009, (LIVE_VIEW_OBJECT,))
    result['GetObject_live_view'] = {
        'response': f'{rc:#06x}', 'data_bytes': len(data) if data else 0,
        'jpeg_soi_at': data.find(b'\xff\xd8\xff') if data else -1,
        'jpeg_eoi': bool(data and b'\xff\xd9' in data[-4096:])}
    return result


def parse_control(text):
    """'D2C3:2' -> (0xD2C3, 2): a 0x9207 control code and its UINT16 value (2 press, 1 release)."""
    code, sep, value = text.partition(':')
    if not sep:
        raise ValueError(f'expected CODE:VALUE, got {text!r}')
    code, value = int(code, 16), int(value, 0)
    if not 0 <= code <= 0xFFFF or not 0 <= value <= 0xFFFF:
        raise ValueError(f'control out of range: {text!r}')
    return code, value


def changed_properties(before, after):
    """{'0xd217': [old, new]} for every property whose current value differs."""
    out = {}
    for code in sorted(set(before) | set(after)):
        old, new = before.get(code, {}).get('current'), after.get(code, {}).get('current')
        if old != new:
            out[f'{code:#06x}'] = [old, new]
    return out


def control_steps(ptp, controls, *, settle, screen):
    """Send each 0x9207 control with a 2-byte payload (ControlDevice copies it into a 2-byte stack
    slot, E0820), then record the screendump tag and the properties that changed."""
    def props():
        rc, data = ptp.transact(0x9209)
        return parse_properties(data) if rc == PTP_OK and data else {}

    steps, before = [], props()
    for number, (code, value) in enumerate(controls, 1):
        rc, _ = ptp.transact(SET_CONTROL_DEVICE_B, (code,), data_out=struct.pack('<H', value))
        time.sleep(settle)
        tag = f'control-{number:02d}-{code:04x}-{value}'
        screen(tag)
        after = props()
        steps.append({'code': f'{code:#06x}', 'value': value, 'response': f'{rc:#06x}', 'lcd': tag,
                      'changed': changed_properties(before, after)})
        before = after
    return steps


def interrupt_event(host, endpoint, retries):
    try:
        raw = host.interrupt_in(endpoint, retries=retries)
    except (TimeoutError, RuntimeError) as error:   # an absent event is reported, not invented
        return {'observed': False, 'reason': type(error).__name__}
    if len(raw) < PTP_HEADER.size:
        return {'observed': True, 'raw_hex': raw.hex()}
    length, kind, code, tid = PTP_HEADER.unpack_from(raw)
    params = [f'{p:#x}' for (p,) in struct.iter_unpack('<I', raw[PTP_HEADER.size:length][:12])]
    return {'observed': True, 'kind': kind, 'code': f'{code:#06x}', 'params': params}


def rung_checks(report):
    """Pass/fail of each PC Remote rung, from bytes the guest produced in this run."""
    enum = report.get('enumeration') or {}
    ptp = report.get('ptp') or {}
    device = bytes.fromhex(enum.get('device_hex', ''))
    wb = ptp.get('SetControlDeviceA_white_balance', {})
    live = ptp.get('GetObject_live_view', {})
    dev_info = ptp.get('GetDeviceInfo', {})
    return {
        'a_dwc3_run_after_vbus': bool(int(report.get('registers_vbus', {}).get('DCTL', '0x0'), 16) & DCTL_RUN),
        'b_enumerated_054c_0caa': device[8:12] == b'\x4c\x05\xaa\x0c' and enum.get('get_configuration_hex') == '01',
        'b_still_image_bulk_pair': bool(report.get('endpoints')),
        'c_get_device_info_ilce_6400': dev_info.get('response') == '0x2001' and dev_info.get('model') == 'ILCE-6400',
        'c_open_session': ptp.get('OpenSession') == '0x2001',
        'd_sdio_connect_1_2_3': all(ptp.get(f'SDIOConnect{i}', {}).get('response') == '0x2001' for i in (1, 2, 3)),
        'd_get_ext_device_info': ptp.get('GetExtDeviceInfo', {}).get('properties', 0) > 0,
        'd_get_all_device_prop_data': ptp.get('GetAllDevicePropData', {}).get('count', 0) > 0,
        'e_set_control_read_back': wb.get('response') == '0x2001' and wb.get('after') == wb.get('requested')
        and wb.get('before') != wb.get('requested'),
        'lv_live_view_jpeg': live.get('response') == '0x2001' and live.get('jpeg_soi_at', -1) >= 0,
    }


def run(args) -> dict:
    report_dir = args.report_dir.resolve()
    if not report_dir.is_relative_to((PROJECT_ROOT / 'artifacts').resolve()):
        raise SystemExit('reports must stay under artifacts/')
    idt_cam = args.data_dir / 'idt_cam.bin'
    if not idt_cam.is_file() or digest(idt_cam) != IDT_CAM_SHA256:
        raise SystemExit(f'{idt_cam}: the packaged ILCE-6400 sabin/idt_cam.bin is required (E0818)')
    report_dir.mkdir(parents=True, exist_ok=False)
    binary = args.qemu_dir / 'build/qemu-system-arm'
    report = dict(status='running', tool_sha256=digest(Path(__file__)), qemu_binary_sha256=digest(binary),
                  av_cam_sha256=digest(args.data_dir / 'av-cam.bin'), idt_cam_sha256=IDT_CAM_SHA256,
                  ulogio_sha256=digest(args.ulogio), events=[],
                  limitations=['QEMU only; the DWC3 model is a contract model, not hardware.',
                               'LIVEVIEW_SOURCE=bars fixture: the live-view JPEG content is not a picture.',
                               'Packaged inputs with a stand-in ulogio.bin, NFC_RFDET_IDLE=1, no lens, '
                               'no SD card, HDMI unplugged.'])
    rear_panel = _load_rear_panel()
    with tempfile.TemporaryDirectory(prefix='a6400-pcremote-') as temp:
        scratch = Path(temp)
        qmp_path, usb_path = scratch / 'qmp', scratch / 'usbhost'
        env = build_wbi_env(run_dir=scratch / 'run', sd_image=Path(), sd_sha256='', qmp_sock=qmp_path,
                            ser_sock=scratch / 'serial', ulogio=args.ulogio, qemu_dir=args.qemu_dir,
                            data_dir=args.data_dir, idt_cam=idt_cam,
                            extra_env=dict(SD_IMAGE='', SD_SHA256='', NFC_RFDET_IDLE='1', DWC3_GADGET='1',
                                           USB_VBUS_TEST='1', USB_CID_HIGH='1',
                                           SERIAL=f'file:{scratch / "serial.log"}',
                                           PYTHONDONTWRITEBYTECODE='1'))
        env['QEMU_EXTRA'] += (f' -net none -no-reboot'
                              f' -chardev socket,id=usbhost,path={usb_path},server=on,wait=off'
                              ' -global cxd90045-dwc3.chardev=usbhost'
                              ' -global cxd90045-dwc3.strict-ep0=on -global cxd90045-dwc3.strict-bulk=on'
                              ' -global cxd90045-dwc3.captured-start-gate=on')
        report['options'] = {k: env[k] for k in sorted(env) if k.isupper() and (
            k in ('QEMU_EXTRA', 'LIVEVIEW_SOURCE', 'NFC_RFDET_IDLE', 'EMOUNT_LENS', 'HDMI_PLUGGED')
            or k.startswith(('DWC3', 'USB_')))}
        report['options']['QEMU_EXTRA'] = report['options']['QEMU_EXTRA'].replace(str(scratch), '$SCRATCH')
        started = time.monotonic()
        deadline = started + args.seconds

        def note(kind, **data):
            report['events'].append(dict(t=round(time.monotonic() - started, 1), kind=kind, **data))

        log = (report_dir / 'console.log').open('wb')
        proc = subprocess.Popen(['bash', str(PROJECT_ROOT / 'emulators/qemu-a6400/run.sh')], cwd=PROJECT_ROOT,
                                env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True)
        qmp = host_socket = None

        def registers():
            out = {}
            for name, address in DWC3_REGISTERS.items():
                text = qmp.command('human-monitor-command', **{'command-line': f'xp /1wx {address:#x}'})
                match = re.search(r':\s*(0x[0-9a-fA-F]+)', text)
                out[name] = match.group(1) if match else text.strip()
            return out

        def screen(tag):
            image = report_dir / f'{tag}.ppm'
            qmp.command('screendump', filename=str(image), device='vph', head=0)
            note('lcd', tag=tag, sha256=digest(image), nonblack=count_nonblack_pixels(image))

        def alive():
            if proc.poll() is not None:
                raise RuntimeError(f'QEMU exited: {proc.returncode}')
            if time.monotonic() > deadline:
                raise TimeoutError('run deadline reached')

        try:
            qmp = rear_panel.Qmp(qmp_path, proc)
            qmp.socket.settimeout(60)
            table_va, _ = find_sequencer_table_va(args.data_dir / 'av-cam.bin')
            while True:   # live view: av-cam sequencer step 42 and a non-black LCD
                alive()
                time.sleep(5)
                qmp.command('pmemsave', val=BSS_SCAN_PA, size=BSS_SCAN_SIZE, filename=str(scratch / 'bss'))
                seq = find_sequencer_in_ram((scratch / 'bss').read_bytes(), table_va)
                qmp.command('screendump', filename=str(scratch / 'lv.ppm'), device='vph', head=0)
                if seq and seq.get('step', 0) >= 42 and count_nonblack_pixels(scratch / 'lv.ppm') > 1000:
                    note('live_view', sequencer=seq)
                    break
            screen('live-view')
            for tag, keys in MENU_STEPS:
                for key in keys:
                    alive()
                    rear_panel.press_control(qmp, key)
                    time.sleep(args.key_settle)
                screen(f'menu-{tag}')
            host_socket = socket.socket(socket.AF_UNIX)
            host_socket.connect(str(usb_path))
            host_socket.settimeout(0.2)
            qmp.command('qom-set', path='/machine', property='usb-vbus', value=True)
            if qmp.command('qom-get', path='/machine', property='usb-vbus') is not True:
                raise RuntimeError('VBUS readback disagrees')
            note('vbus', present=True)
            while not int(registers()['DCTL'], 16) & DCTL_RUN:
                alive()
                time.sleep(2)
            report['registers_vbus'] = registers()
            note('dwc3_run')
            time.sleep(args.settle)
            screen('vbus')
            host = SlowHost(host_socket, deadline=deadline, retries=args.retries)
            try:
                host.connect()
                time.sleep(args.settle)
                report['enumeration'] = host.enumerate_device()
                out_ep, in_ep = still_image_endpoints(report['enumeration'])
                report['endpoints'] = {'bulk_out': out_ep, 'bulk_in': in_ep, 'interrupt_in': 7}
                note('enumerated')
                ptp = PtpSession(host, out_ep, in_ep)
                try:
                    report['ptp'] = ptp_ladder(ptp, white_balance=args.white_balance, wait_polls=args.wait_polls,
                                               poll_delay=args.poll_delay, readback_polls=args.readback_polls)
                finally:
                    report['ptp_log'] = ptp.log
                report['interrupt_event'] = interrupt_event(host, 7, retries=40)
                note('ptp_done')
                screen('after-control')
                if args.control:
                    try:
                        report['controls'] = control_steps(ptp, args.control, settle=args.control_settle,
                                                           screen=screen)
                    finally:
                        report['ptp_log'] = ptp.log
                    note('controls_done')
                host.disconnect()
            finally:
                report['token_tail'] = host.events[-200:]
            qmp.command('qom-set', path='/machine', property='usb-vbus', value=False)
            report['rungs'] = rung_checks(report)
            passed = sum(report['rungs'].values())
            report['rungs_passed'] = f'{passed}/{len(report["rungs"])}'
            report['status'] = 'observed' if passed == len(report['rungs']) else 'boundary'
        except Exception as error:   # report every stop with its reason
            report['status'] = 'stopped'
            report['stop_reason'] = f'{type(error).__name__}: {error}'
        finally:
            if host_socket:
                host_socket.close()
            if qmp:
                try:
                    qmp.command('quit')
                except Exception:   # noqa: BLE001 - the process is reaped below either way
                    pass
                qmp.close()
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                proc.terminate()
                proc.wait(10)
            log.close()
            serial = scratch / 'serial.log'
            if serial.exists():
                (report_dir / 'serial.log').write_bytes(serial.read_bytes())
                report['serial_kernel_bug_lines'] = serial.read_bytes().count(b'kernel BUG')
            report['elapsed_seconds'] = round(time.monotonic() - started, 1)
            (report_dir / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--qemu-dir', type=Path, required=True)
    parser.add_argument('--data-dir', type=Path, required=True,
                        help='packaged ILCE-6400 2.00 inputs (qemu_packaged_inputs), with idt_cam.bin')
    parser.add_argument('--ulogio', type=Path, required=True, help='ulogio.bin staged into /setting')
    parser.add_argument('--report-dir', type=Path, required=True)
    parser.add_argument('--seconds', type=int, default=1800, help='whole-run deadline')
    parser.add_argument('--key-settle', type=float, default=2.5, help='seconds after each rear key')
    parser.add_argument('--settle', type=float, default=5.0, help='seconds after DWC3 RUN and after CONN')
    parser.add_argument('--retries', type=int, default=6000, help='NAK retries per host token')
    parser.add_argument('--white-balance', type=lambda v: int(v, 0), default=6,
                        help='0x5005 value to set (6 = Incandescent)')
    parser.add_argument('--wait-polls', type=int, default=30, help='0x9209 polls for 0xD221 = 1')
    parser.add_argument('--readback-polls', type=int, default=30)
    parser.add_argument('--poll-delay', type=float, default=10.0)
    parser.add_argument('--control', type=parse_control, action='append', default=[], metavar='CODE:VALUE',
                        help='after the ladder, send SetControlDeviceB 0x9207 CODE (hex) with this UINT16 '
                             'value; repeat in order, e.g. --control D2C3:2 --control D2C3:1 (E0820)')
    parser.add_argument('--control-settle', type=float, default=8.0,
                        help='seconds after each 0x9207 call before the screendump')
    args = parser.parse_args(argv)
    report = run(args)
    print(json.dumps({k: report.get(k) for k in (
        'status', 'stop_reason', 'rungs_passed', 'rungs', 'elapsed_seconds')}, indent=2))
    return 0 if report['status'] == 'observed' else 2


if __name__ == '__main__':
    raise SystemExit(main())
