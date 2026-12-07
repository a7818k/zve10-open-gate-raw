"""Independently replay the E0780 diagnostic fields on original Thumb bytes."""

from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sqlite3
from struct import iter_unpack
from argparse import ArgumentParser

from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs
import unicorn as u
from unicorn import arm_const as ar

BASE, TABLE = 0x635C6000, 0x645773C8
MSG, STACK, RET, LOG = 0x10000000, 0x10001000, 0x10002000, 0x6393FF0C
CFG, CFG_END = 0x64407000, 0x64409000
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
REGS = (ar.UC_ARM_REG_R0, ar.UC_ARM_REG_R1, ar.UC_ARM_REG_R2, ar.UC_ARM_REG_R3)
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)
NORMAL = {
    0x63BD70F2: "nonzero",
    0x63BD712A: "nonzero",
    0x63BD8CEE: "exact-one",
    0x63BD9060: "exact-one",
}


def transformed(pc, value):
    mode = NORMAL.get(pc)
    if mode == "nonzero":
        return int(value != 0)
    if mode == "exact-one":
        return int(value == 1)
    return value


def vm_word(value, n, signed):
    return (
        int.from_bytes(value.to_bytes(n, "little"), "little", signed=signed)
        & 0xFFFFFFFF
    )


class Checker:
    def __init__(self, image, entry, size, comparison_pcs):
        self.image, self.entry = image, entry
        self.window = ((entry, entry + size), (0x63BE0C7C, 0x63BE0C88))
        self.comparison_pcs = comparison_pcs
        self.vm = u.Uc(u.UC_ARCH_ARM, u.UC_MODE_THUMB)
        for page in {
            p
            for a, b in self.window
            for p in range(a & ~4095, (b + 4095) & ~4095, 4096)
        }:
            self.vm.mem_map(page, 4096, u.UC_PROT_READ | u.UC_PROT_EXEC)
            self.vm.mem_write(page, image[page - BASE : page - BASE + 4096])
        self.extra_reads = ()
        if entry == 0x63BD6734:
            got, control = 0x645A6BE0, 0x643334E8
            assert (
                int.from_bytes(image[got - BASE : got - BASE + 4], "little") == control
            )
            self.vm.mem_map(got & ~4095, 4096, u.UC_PROT_READ)
            self.vm.mem_write(got, image[got - BASE : got - BASE + 4])
            self.vm.mem_map(control & ~4095, 4096, u.UC_PROT_READ)
            self.extra_reads = ((got, got + 4), (control + 0xE0, control + 0xE1))
        for a, n in ((MSG, 4096), (CFG, CFG_END - CFG)):
            self.vm.mem_map(a, n, u.UC_PROT_READ)
        self.vm.mem_map(STACK, 4096, u.UC_PROT_READ | u.UC_PROT_WRITE)
        self.vm.hook_add(u.UC_HOOK_CODE, self.instruction)
        self.vm.hook_add(u.UC_HOOK_MEM_WRITE | u.UC_HOOK_MEM_READ, self.data)
        self.vm.hook_add(u.UC_HOOK_MEM_INVALID, self.boundary)
        self.reset = self.vm.context_save()
        self.count = 0

    def instruction(self, vm, pc, n, _):
        assert any(lo <= pc < pc + n <= hi for lo, hi in self.window), hex(pc)
        self.path.append(pc)
        if pc in self.comparison_pcs:
            self.compares[pc] = (
                vm.reg_read(REGS[2]),
                vm.reg_read(REGS[self.comparison_pcs[pc]]),
                set(self.field_reads),
            )
            self.field_reads.clear()

    def data(self, vm, kind, addr, n, value, _):
        end = addr + n
        if STACK <= addr < end <= STACK + 4096:
            return
        assert kind == u.UC_MEM_READ
        if CFG <= addr < end <= CFG_END or MSG <= addr < end <= MSG + 64:
            self.field_reads.update(range(addr, end))
        else:
            assert any(
                lo <= addr < end <= hi for lo, hi in (*self.window, *self.extra_reads)
            ), (hex(addr), n)

    def boundary(self, vm, kind, addr, n, value, _):
        if kind != u.UC_MEM_FETCH_UNMAPPED or addr not in (LOG, RET):
            self.invalid = (kind, hex(addr), hex(vm.reg_read(ar.UC_ARM_REG_PC)))
            return False
        self.stops.append((addr, tuple(vm.reg_read(r) for r in REGS)))
        return False

    def run(self, initial, packet, marker=1):
        self.field_reads = set()
        self.compares = {}
        self.path = []
        self.stops = []
        self.invalid = None
        self.count += 1
        vm = self.vm
        vm.context_restore(self.reset)
        vm.mem_write(CFG, bytes(initial))
        vm.mem_write(MSG, bytes(packet))
        for r, v in (
            (REGS[0], MSG),
            (REGS[1], marker),
            (ar.UC_ARM_REG_SP, STACK + 2048),
            (ar.UC_ARM_REG_LR, RET | 1),
        ):
            vm.reg_write(r, v)
        try:
            vm.emu_start(self.entry | 1, 0, count=1100)
        except u.UcError as error:
            assert self.invalid is None and error.errno == u.UC_ERR_FETCH_UNMAPPED, (
                hex(self.entry),
                self.invalid,
                error,
            )
        assert len(self.stops) == 1
        return *self.stops[0], self.compares, self.path


def addr_fmt(image, addr):
    return image[addr - BASE : addr - BASE + 160].split(b"\0", 1)[0].decode("ascii")


def immediate_target(image, pc):
    compare, branch, *_ = list(MD.disasm(image[pc - BASE : pc - BASE + 8], pc))
    assert compare.mnemonic == "cmp" and compare.op_str in ("r2, r3", "r2, r1")
    assert branch.mnemonic in ("beq", "beq.w")
    return int(branch.op_str[1:], 16), int(compare.op_str[-1])


def adjust(cfg, msg, all_fields, offset, n, target_pc=None):
    for field in all_fields:
        if target_pc == field["pc"]:
            continue
        req = field["offset"]
        w, r = field["widths"]
        if req < offset + n and offset < req + r:
            start = field["state"] - CFG
            raw = int.from_bytes(
                msg[req : req + r], "little", signed=field["signed"][1]
            )
            cfg[start : start + w] = (raw & ((1 << (w * 8)) - 1)).to_bytes(w, "little")


def verify(image, source, index):
    assert (
        len(image) == 16_674_456
        and sha256(image).hexdigest() == source["sha256"] == SHA
    )
    assert index.execute(
        "select value from meta where key='image_sha256'"
    ).fetchone() == (SHA,)
    raw_rows = {
        row[0]: row[3]
        for row in iter_unpack("<4I", image[TABLE - BASE : TABLE - BASE + 285 * 16])
    }
    formats = defaultdict(set)
    cases = 0
    proven = []
    for method in source["methods"]:
        entry, commands, fields = method["entry"], method["commands"], method["fields"]
        assert commands and all(raw_rows[cid] == entry | 1 for cid in commands)
        assert index.execute(
            "select size from function where va=?", (entry,)
        ).fetchone() == (method["size"],)
        targets = {
            field["pc"]: immediate_target(image, field["pc"]) for field in fields
        }
        checker = Checker(
            image, entry, method["size"], {pc: desc[1] for pc, desc in targets.items()}
        )
        for cid in commands:
            baseline = bytearray(64)
            baseline[2:4] = cid.to_bytes(2, "little")
            zero = bytes(CFG_END - CFG)
            stop, _, observed, path = checker.run(zero, baseline)
            assert stop == RET and list(observed) == [
                field["pc"] for field in fields
            ], (hex(cid), observed)
            for field in fields:
                if not field["qualify"]:
                    continue
                pc, offset = field["pc"], field["offset"]
                address = field["state"] - CFG
                old_width, new_width = field["widths"]
                old_signed, new_signed = field["signed"]
                fmt, name = field["format"], field["name"]
                suffix = f"[{field['tag']}] cur:%d req:%d"
                assert addr_fmt(image, fmt) == "FW: LiroSeq ParamCheckErr@%s" + suffix
                assert addr_fmt(image, name).startswith("Check")
                equal_target, compare_reg = targets[pc]
                earlier = [peer for peer in fields if peer["pc"] < pc]
                for side, width in ((0, old_width), (1, new_width)):
                    patterns = [1 << (8 * i) for i in range(width)] + [
                        1 << (width * 8 - 1),
                        (1 << (width * 8)) - 1,
                    ]
                    for raw in patterns:
                        cfg, msg = bytearray(zero), bytearray(baseline)
                        if side == 0:
                            cfg[address : address + width] = raw.to_bytes(
                                width, "little"
                            )
                            pair = (vm_word(raw, width, old_signed), 0)
                        else:
                            msg[offset : offset + width] = raw.to_bytes(width, "little")
                            adjust(cfg, msg, earlier, offset, width, target_pc=pc)
                            pair = (0, vm_word(raw, width, new_signed))
                        stop, regs, obs, path = checker.run(cfg, msg)
                        expected_cmp = (pair[0], transformed(pc, pair[1]))
                        assert pc in obs and obs[pc][:2] == expected_cmp, (
                            hex(cid),
                            field,
                            side,
                            hex(raw),
                            obs[pc],
                            expected_cmp,
                        )
                        if expected_cmp[0] != expected_cmp[1]:
                            assert stop == LOG and regs == (fmt, name, *pair), (
                                hex(cid),
                                field,
                                side,
                                hex(raw),
                                stop,
                                regs,
                            )
                            assert equal_target not in path[path.index(pc) + 1 :]
                        else:
                            assert (
                                stop == RET and path[path.index(pc) + 2] == equal_target
                            )
                        consumed = obs[pc][2]
                        assert (
                            set(range(field["state"], field["state"] + old_width))
                            <= consumed
                        )
                        assert (
                            set(range(MSG + offset, MSG + offset + new_width))
                            <= consumed
                        )
                cfg, msg = bytearray(zero), bytearray(baseline)
                msg[offset : offset + new_width] = (0x57).to_bytes(new_width, "little")
                adjust(cfg, msg, fields, offset, new_width)
                expected = transformed(pc, 0x57)
                if pc in NORMAL:
                    cfg[address] = expected
                stop, _, seen, path = checker.run(cfg, msg)
                assert stop == RET and seen[pc][:2] == (expected, expected)
                assert path[path.index(pc) + 2] == equal_target
                cfg[address : address + old_width] = bytes(old_width)
                for marker in (0, 2, 255, 0x10001):
                    stop, _, seen, _ = checker.run(cfg, msg, marker)
                    assert stop == RET and pc not in seen
                if pc in NORMAL:
                    for old in (0, 1):
                        cfg[address] = old
                        for raw in range(256):
                            msg[offset] = raw
                            stop, regs, seen, path = checker.run(cfg, msg)
                            normalized = transformed(pc, raw)
                            assert seen[pc][:2] == (old, normalized)
                            if old == normalized:
                                assert (
                                    stop == RET
                                    and path[path.index(pc) + 2] == equal_target
                                )
                            else:
                                assert stop == LOG and regs == (fmt, name, old, raw)
                formats[field["tag"]].add(fmt)
                proven.append(
                    {
                        "command": cid,
                        "entry": entry,
                        "equal": equal_target,
                        "compare_register": compare_reg,
                        "request_transform": NORMAL.get(pc, "identity"),
                        **field,
                    }
                )
        cases += checker.count
    assert len(formats) == source["indexed_format_count"]
    for tag, seen in formats.items():
        known = {
            va
            for (va,) in index.execute(
                "SELECT string_va FROM string_tag WHERE tag=?", (tag,)
            )
        }
        assert seen == known, (tag, seen, known)
    return proven, cases


def main():
    if not __debug__:
        raise RuntimeError("This evidence verifier requires Python assertions.")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("manifest", type=Path)
    parser.add_argument("database", type=Path)
    args = parser.parse_args()
    image = args.image.read_bytes()
    source = json.loads(args.manifest.read_text())
    conn = sqlite3.connect(f"file:{args.database.resolve()}?mode=ro", uri=True)
    rows, count = verify(image, source, conn)
    scopes = Counter(row["source"] for row in rows)
    print(
        json.dumps(
            {
                "image_sha256": SHA,
                "tags": source["indexed_format_count"],
                "trials": count,
                "sites_by_source": dict(scopes),
                "sites": rows,
            },
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
