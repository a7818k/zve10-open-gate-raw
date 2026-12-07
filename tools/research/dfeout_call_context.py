"""Prepare bounded passive call-context probes for the ILCE-6400 v2.00 ORIL."""

import argparse
import hashlib
import json
from pathlib import Path
import struct

from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM, CS_MODE_THUMB
from capstone.arm import ARM_OP_IMM, ARM_OP_REG

BASE = 0x635C6000
CODE_END = 0x63DD0000
IMAGE_SHA256 = '90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e'
MAGIC = b'DFECALL1'
MAX_RECORDS = 4096
REGISTERS = {**{f'r{i}': i for i in range(15)}, 'sb': 9, 'sl': 10, 'fp': 11, 'ip': 12, 'sp': 13, 'lr': 14}


def number(value):
    if isinstance(value, str):
        value = int(value, 0)
    if type(value) is not int or not 0 <= value <= 0xFFFFFFFF:
        raise ValueError(f'expected a 32-bit unsigned integer, got {value!r}')
    return value


def decode_return(image, link):
    """Recover a single BL/BLX instruction ending at this candidate LR."""
    end = link & ~1
    if not BASE + 4 <= end < CODE_END or not link & 1 and end % 4:
        raise ValueError(f'return outside aligned ORIL code: {link:#x}')
    decoder = Cs(CS_ARCH_ARM, CS_MODE_THUMB if link & 1 else CS_MODE_ARM)
    decoder.detail = True
    candidates = []
    for size in ((2, 4) if link & 1 else (4,)):
        pc = end - size
        data = image[pc-BASE:end-BASE]
        insn = next(decoder.disasm(data, pc), None)
        if insn is None or insn.size != size or insn.mnemonic not in ('bl', 'blx'):
            continue
        op, = insn.operands
        if op.type == ARM_OP_IMM:
            operand, indirect = op.imm & 0xFFFFFFFF, 0
        elif op.type == ARM_OP_REG and insn.reg_name(op.reg) in REGISTERS:
            operand, indirect = REGISTERS[insn.reg_name(op.reg)], 1
        else:
            continue
        candidates.append((pc, link, operand, indirect, size, int.from_bytes(data, 'little')))
    if len(candidates) != 1:
        raise ValueError(f'{link:#x} has {len(candidates)} preceding BL/BLX candidates')
    return candidates[0]


def discovered_returns(image, stream):
    """Filter ORIL-looking words from a bounded discovery capture by native call encoding."""
    words = set()
    footer = False
    header = stream.readline(256).split()
    if header[:1] != ['begin'] or 'calls=0' not in header:
        raise ValueError('expected zero-call discovery header')
    for line in stream:
        if len(line) > 32768:
            raise ValueError('oversize discovery record')
        fields = line.split()
        if fields[:1] == ['end']:
            footer = 'limited=0' in fields
            break
        if fields[:1] != ['snapshot']:
            continue
        words.update(int(f[3:], 16) for f in fields if f.startswith('lr='))
        words.update(int(f.split(':')[1], 16) for f in fields if f.startswith('R'))
        if len(words) > 65536:
            raise ValueError('too many distinct discovery words')
    if not footer:
        raise ValueError('incomplete or limited discovery capture')
    returns = []
    for word in sorted(words):
        try:
            decode_return(image, word)
        except ValueError:
            continue
        returns.append(word)
    if not returns:
        raise ValueError('no decodable return candidates in discovery capture')
    return returns


def prepare(image, writers, returns, max_samples=4096):
    if hashlib.sha256(image).hexdigest() != IMAGE_SHA256:
        raise ValueError('unexpected ILCE-6400 ORIL digest')
    if isinstance(writers, dict):
        writers = [(pc, addr, value) for pc, pairs in writers.items() for addr, value in pairs]
    if not isinstance(writers, list) or not 1 <= len(writers) <= MAX_RECORDS:
        raise ValueError('supply 1..4096 writer triples')
    if not isinstance(returns, list) or len(returns) > MAX_RECORDS or not 1 <= max_samples <= 65536:
        raise ValueError('supply at most 4096 return addresses and a 1..65536 sample limit')
    triples = sorted({tuple(map(number, row)) for row in writers})
    records = []
    for pc, addr, value in triples:
        if not BASE <= pc < CODE_END or pc % 2 or not 0xF0000000 <= addr <= 0xFFFFFFFF:
            raise ValueError(f'unexpected writer PC or device address: {pc:#x}, {addr:#x}')
        first, = struct.unpack_from('<H', image, pc - BASE)
        records.append(struct.pack('<4I', pc, addr, value, first))
    calls = [decode_return(image, ret) for ret in sorted(set(map(number, returns)))]
    if len({c[0] for c in calls}) != len(calls):
        raise ValueError('ambiguous caller ISA at one instruction address')
    header = MAGIC + struct.pack('<3I', len(records), len(calls), max_samples)
    return header + b''.join(records) + b''.join(struct.pack('<6I', *c) for c in calls)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--firmware', required=True, type=Path)
    parser.add_argument('--writers', required=True, type=Path, help='JSON triples or PC-to-address/value pairs')
    source = parser.add_mutually_exclusive_group()
    source.add_argument('--returns', type=Path, help='JSON list of ISA-tagged LR values')
    source.add_argument('--discover-from', type=Path, help='completed zero-call capture')
    parser.add_argument('--output', required=True, type=Path)
    parser.add_argument('--max-samples', default=4096, type=int)
    args = parser.parse_args()
    try:
        image = args.firmware.read_bytes()
        returns = json.loads(args.returns.read_text()) if args.returns else []
        if args.discover_from:
            with args.discover_from.open() as stream:
                returns = discovered_returns(image, stream)
        data = prepare(image, json.loads(args.writers.read_text()), returns, args.max_samples)
        with args.output.open('xb') as f:
            f.write(data)
    except (OSError, TypeError, ValueError) as error:
        parser.exit(2, f'{error}\n')
    print(f'{args.output} SHA-256 {hashlib.sha256(data).hexdigest()}')


if __name__ == '__main__':
    main()
