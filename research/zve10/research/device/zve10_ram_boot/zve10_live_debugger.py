"""Stage and operate the RAM-only ZV-E10 live-view TCP debugger."""
import argparse
import ipaddress
import json
from pathlib import Path
import socket
import struct
import subprocess
import time

ROOT = Path(__file__).resolve().parents[3]
OUT = ROOT / '.local/out/zve10-tcp-debugger'
SOURCE = Path(__file__).with_suffix('.c')
DEFAULT_GCC = 'C:/msys64/ucrt64/bin/arm-none-eabi-gcc.exe'
PORT = 4642
FRAME = 4096
HEADER = struct.Struct('<IHHIiIIII')
MAGIC = 0x44343641
PING, READ_WORD, SNAPSHOT, GATE_TEST, ISP_ROUTE_TRACE = 13, 32, 33, 34, 35
GATES = {'ofmt0': 1, 'mwrap0': 16}
FIELDS = (
    'samples', 'elapsed_us', 'gates_first', 'gates_last', 'receive_active', 'link_active',
    'bof_seen', 'mwrap_enabled', 'mwrap0_first', 'mwrap0_last', 'mwrap0_changed_bits',
    'mwrap1_changed_bits', 'writer_busy', 'writer_first', 'writer_last',
)
OBSERVATION = struct.Struct(f'<{len(FIELDS)}I')


def request(camera, op, arg=0):
    header = HEADER.pack(MAGIC, 1, op, 1, 0, 0, 0, arg, 0)
    with socket.create_connection((camera, PORT), timeout=3) as connection:
        if op == ISP_ROUTE_TRACE:
            connection.settimeout(55)
        connection.sendall(header.ljust(FRAME, b'\0'))
        with connection.makefile('rb') as stream:
            frame = stream.read(FRAME)
    if len(frame) != FRAME:
        raise RuntimeError('Incomplete camera reply')
    magic, version, reply_op, request_id, status, length, _, reply_arg, _ = HEADER.unpack_from(frame)
    if (magic, version, reply_op, request_id, reply_arg) != (MAGIC, 1, op, 1, arg):
        raise RuntimeError('Mismatched camera reply')
    if length > FRAME - HEADER.size:
        raise RuntimeError('Invalid camera reply length')
    return status, frame[HEADER.size:HEADER.size + length]


def measurements(payload, names):
    if len(payload) != len(names) * OBSERVATION.size:
        raise RuntimeError('Incomplete capture measurements')
    return {name: dict(zip(FIELDS, values))
            for name, values in zip(names, OBSERVATION.iter_unpack(payload))}


def gate_result(report, gate):
    before, during, after = (report[name] for name in ('before', 'during', 'after'))
    return {
        'gate_observed_off': bool(during['samples'] and not during['gates_first'] & gate),
        'gate_observed_restored': bool(after['gates_last'] & gate),
        'preview_observed_recovered': bool(
            after['gates_last'] == before['gates_first'] and after['receive_active']
            and after['mwrap0_changed_bits'] and not after['bof_seen']
        ),
    }


def isp_route_samples(payload):
    if len(payload) < 8 or len(payload) % 4:
        raise RuntimeError('Incomplete ISP route trace')
    count, size, *words = struct.unpack(f'<{len(payload) // 4}I', payload)
    if size * 4 != len(payload) or count not in range(4) or (not count and words):
        raise RuntimeError('Invalid ISP route trace header')
    width = len(words) // count if count else 1
    if not width or not width % 2 or width * count != len(words):
        raise RuntimeError('Invalid ISP route trace record size')
    return {
        name: dict(elapsed_us=values[0], registers={
            f'{address:#010x}': f'{value:#010x}' for address, value in zip(values[1::2], values[2::2])
        })
        for name, values in zip(('before', 'writer_busy', 'writer_idle'),
                                (words[i:i + width] for i in range(0, len(words), width)))
    }


def stage(peer, compiler):
    from test_bayer_senser import TerminalSession, _preflight, senserShellCommand
    from pmca.platform.backend.senser import SenserPlatformBackend

    OUT.mkdir(parents=True, exist_ok=True)
    binary = OUT / 'zve10_live_debugger'
    peer_word = int.from_bytes(ipaddress.IPv4Address(peer).packed, 'little')
    subprocess.run([
        compiler, '-mcpu=cortex-a5', '-marm', '-Os', '-Wall', '-Wextra',
        '-fomit-frame-pointer', '-ffreestanding', '-nostdlib', '-static',
        f'-DHOST_IPV4=0x{peer_word:08x}U', '-Wl,-e,_start,-Ttext=0x10000,--build-id=none',
        str(SOURCE), '-lgcc', '-o', str(binary),
    ], check=True)
    ready = False

    def deploy(device):
        nonlocal ready
        SenserPlatformBackend(device).start()
        device.setTerminalEnable(False)
        device.setTerminalEnable(True)
        allowed = set()
        terminal = TerminalSession(device.dev, allowed)

        def run(command):
            allowed.add(command)
            status, output = terminal.run(command, timeout=10)
            if status:
                raise RuntimeError(f'Camera command failed ({status}): {command}\n{output}')
            return output

        try:
            run('mkdir -p /tmp_bt/zdt; chmod 700 /tmp_bt/zdt')
            run('cd /tmp_bt/zdt')
            device.writeFile('/tmp_bt/zdt/liveprobe.new', binary.read_bytes())
            while device.dev.readTerminal():
                pass
            run('chmod 700 liveprobe.new')
            run('busybox killall liveprobe 2>/dev/null || true')
            run('mv liveprobe.new liveprobe')
            run("(trap '' HUP; ./liveprobe </dev/null >live.log 2>&1 &)")
            time.sleep(0.5)
            detail = run('cat live.log; busybox pidof liveprobe')
            print(detail, flush=True)
            ready = 'TCP_PROBE_READY' in detail
        finally:
            device.setTerminalEnable(False)

    _preflight()
    senserShellCommand(complete=deploy)
    if not ready:
        raise RuntimeError('The camera did not report the listener ready')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    install = commands.add_parser('stage')
    install.add_argument('peer', help='IPv4 address of the PC as seen by the camera')
    install.add_argument('--compiler', default=DEFAULT_GCC)
    for name in ('ping', 'read', 'snapshot', 'gate-test', 'isp-route-trace'):
        command = commands.add_parser(name)
        command.add_argument('camera')
        if name == 'read':
            command.add_argument('address', type=lambda value: int(value, 0))
        if name == 'gate-test':
            command.add_argument('gate', choices=GATES)

    args = parser.parse_args()
    if args.command == 'stage':
        stage(args.peer, args.compiler)
        return
    if args.command == 'ping':
        status, payload = request(args.camera, PING)
        if status or payload != b'PONG':
            raise RuntimeError('Camera did not answer PING')
        print('PONG')
        return
    if args.command == 'read':
        status, payload = request(args.camera, READ_WORD, args.address)
        if status or len(payload) != 4:
            raise RuntimeError(f'Register read failed ({status})')
        print(f'{args.address:#010x} {int.from_bytes(payload, "little"):#010x}')
        return
    if args.command == 'isp-route-trace':
        status, payload = request(args.camera, ISP_ROUTE_TRACE)
        print(json.dumps({'status': status, 'observations': isp_route_samples(payload)}, indent=2))
        if status:
            raise SystemExit(1)
        return
    gate = GATES[args.gate] if args.command == 'gate-test' else 0
    status, payload = request(args.camera, GATE_TEST if gate else SNAPSHOT, gate)
    report = {'status': status}
    report.update(measurements(payload, ('before', 'during', 'after') if gate else ('baseline',)))
    if gate:
        report.update(gate_result(report, gate))
    print(json.dumps(report, indent=2))
    if status:
        raise SystemExit(1)
    if gate and not report['preview_observed_recovered']:
        raise SystemExit(2)


if __name__ == '__main__':
    main()
