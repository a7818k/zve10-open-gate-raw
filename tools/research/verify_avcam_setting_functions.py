"""Verify the published E0779 ledger against exact image bytes and a regenerated index.

Run from the repository root with Capstone 5.0.7.
"""

from bisect import bisect_right
from collections import Counter
from hashlib import sha256
import json
from pathlib import Path
from struct import iter_unpack
from argparse import ArgumentParser
from capstone import CS_ARCH_ARM, CS_MODE_THUMB, Cs

from tools.research import avcam_shards as shards

BASE, TABLE = 0x635C6000, 0x645773C8
SHA = "90d515cfec8b936f1ba9a69dcac462816b880297752a652474d67c4bba39125e"
LOGGER, SETTINGS, TBB = 0x6393FF0C, 0x63BE0C7C, 0x63BD8B40
MD = Cs(CS_ARCH_ARM, CS_MODE_THUMB)


def decode_local_body(image, start, size):
    queue = [start]
    nodes = {}
    end = start + size
    diagnostics = []
    unknown = []
    returns = []
    conditional_body = set()
    while queue:
        pc = queue.pop()
        if pc in nodes:
            continue
        if not start <= pc < end or pc & 1:
            unknown.append(f"branch outside indexed size: {pc:#x}")
            continue
        ins = next(MD.disasm(image[pc - BASE : pc - BASE + 4], pc), None)
        if ins is None or pc + ins.size > end:
            unknown.append(f"undecodable or crossing boundary: {pc:#x}")
            continue
        nodes[pc] = [ins.mnemonic, ins.op_str, ins.size]
        mnemonic = ins.mnemonic.removesuffix(".w")
        op = ins.op_str
        successor = pc + ins.size
        if mnemonic.startswith("it"):
            members = mnemonic[1:]
            if any(c not in "te" for c in members):
                unknown.append(f"unsupported IT mask: {pc:#x} {mnemonic}")
            else:
                for following in list(
                    MD.disasm(
                        image[successor - BASE : successor - BASE + 16], successor
                    )
                )[: len(members)]:
                    conditional_body.add(following.address)
        if (mnemonic in ("bx", "mov") and op in ("lr", "pc, lr")) or (
            mnemonic.startswith(("pop", "ldm")) and "pc" in op
        ):
            returns.append(pc)
            if pc in conditional_body:
                queue.append(successor)
            continue
        if mnemonic in ("svc", "hvc", "smc", "wfi", "wfe", "bkpt", "udf"):
            unknown.append(f"unsupported instruction {pc:#x} {mnemonic}")
        elif mnemonic == "tbb" and pc == TBB and op == "[pc, r2]":
            # E0773 verified the 1..13 bounds and all table branches.
            queue.extend(
                successor + 2 * value
                for value in image[successor - BASE : successor - BASE + 13]
            )
        elif mnemonic in ("bl", "blx"):
            target = int(op[1:], 16) if op.startswith("#") else None
            if target in (LOGGER, SETTINGS) and mnemonic == "bl":
                if target == LOGGER:
                    diagnostics.append((pc, "call", successor))
                queue.append(successor)
            else:
                unknown.append(f"unresolved call {pc:#x} {op}")
        elif mnemonic == "b":
            target = int(op[1:], 16)
            if target == LOGGER:
                diagnostics.append((pc, "tail", None))
            else:
                queue.append(target)
            if pc in conditional_body:
                queue.append(successor)
        elif mnemonic in (
            "cbz",
            "cbnz",
            "beq",
            "bne",
            "bcs",
            "bhs",
            "bcc",
            "blo",
            "bmi",
            "bpl",
            "bvs",
            "bvc",
            "bhi",
            "bls",
            "bge",
            "blt",
            "bgt",
            "ble",
        ):
            queue.extend((int(op.rsplit("#", 1)[1], 16), successor))
        elif mnemonic in ("tbb", "tbh", "bx") or op.startswith("pc,"):
            unknown.append(f"unresolved transfer {pc:#x} {mnemonic} {op}")
        else:
            queue.append(successor)
    return nodes, diagnostics, sorted(set(unknown)), sorted(returns)


def main():
    if not __debug__:
        raise RuntimeError("This evidence verifier requires Python assertions.")
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("image", type=Path)
    parser.add_argument("database", type=Path)
    parser.add_argument("ledger", type=Path)
    args = parser.parse_args()
    image = args.image.read_bytes()
    assert len(image) == 16_674_456 and sha256(image).hexdigest() == SHA
    database = shards._connect(args.database.resolve())
    signals = shards._signals(database)
    assert (
        signals["meta"]["image_sha256"] == SHA
        and int(signals["meta"]["oril_base"], 16) == BASE
    )
    assert len(signals["functions"]) == 58_144
    promoted = shards._propagate(shards._own_domains(signals), signals)
    rows = {
        row[0]: row
        for row in iter_unpack("<4I", image[TABLE - BASE : TABLE - BASE + 285 * 16])
    }
    assert [rows[cid] for cid in sorted(rows)] == [
        (cid, handler, flag, checker)
        for cid, handler, checker, flag, va in signals["commands"]
    ]
    indexed = {
        va: (size, region, origins)
        for va, size, region, origins in database.execute(
            "select va,size,region,origins from function"
        )
    }
    indexed_addresses = sorted(indexed)
    with args.ledger.open() as source:
        ledger = [json.loads(line) for line in source]
    addresses = {int(row["va"], 16) for row in ledger}
    assert len(ledger) == len(addresses) == 392
    occupied = set()
    by_role, by_shard = Counter(), Counter()
    real_entries = {word & ~1 for _, h, _, c in rows.values() for word in (h, c)}
    for item in ledger:
        va = int(item["va"], 16)
        size, region, origins = indexed[va]
        assert item["state"] == "DECOMPILED"
        assert (size, region, origins.split(",")) == (
            item["index_size"],
            item["region"],
            item["origins"],
        )
        assert item["shard"] == promoted.get(va, "9R")
        by_shard[item["shard"]] += 1
        for role, e in item["roles"].items():
            assert {"handler", "checker"} >= {role} and f"command-{role}" in item[
                "origins"
            ]
            column = 1 if role == "handler" else 3
            for cid, evidence in e:
                assert (
                    int(item["raw_pointers"][role][hex(cid)], 16)
                    == rows[cid][column]
                    == va | 1
                )
            by_role[role] += 1
        length = item.get("body_bound_from_completed_replays", size)
        if length > size:
            assert "handler" in item["roles"] and length <= 0x800
            assert all(not va < address < va + length for address in real_entries)
            interior = indexed_addresses[
                bisect_right(indexed_addresses, va) : bisect_right(
                    indexed_addresses, va + length - 1
                )
            ]
            assert interior == [
                int(address, 16) for address in item["interior_index_entries"]
            ]
            assert not addresses & set(interior)
        nodes, log, unknown, returns = decode_local_body(image, va, length)
        assert not unknown and len(nodes) == item["body_instruction_count"]
        assert [hex(pc) for pc in returns] == item["return_sites"]
        assert [
            [hex(pc), kind, hex(dst) if dst else None] for pc, kind, dst in sorted(log)
        ] == item["library_log_edges"]
        body = b"".join(
            image[pc - BASE : pc - BASE + n] for pc, (_, _, n) in sorted(nodes.items())
        )
        assert sha256(body).hexdigest() == item["body_sha256"]
        for pc, (_, _, n) in nodes.items():
            for halfword in range(pc, pc + n, 2):
                assert halfword not in occupied
                occupied.add(halfword)
        if "handler" in item["roles"]:
            assert item["handler_trace_instruction_count"] == len(nodes)
        if "checker" in item["roles"]:
            verified = {int(pc, 16) for pc in item["checker_witness_sites"]}
            compare = {
                pc
                for pc, (m, op, n) in nodes.items()
                if m == "cmp"
                and (op == "r2, r3" or (pc == 0x63BD6B86 and op == "r1, r3"))
            }
            assert verified == compare
    assert by_role == {"handler": 204, "checker": 188}
    assert by_shard == {"9R": 381, "1C": 6, "2F": 3, "2A": 2}
    print(dict(sorted(by_role.items())), dict(sorted(by_shard.items())))


if __name__ == "__main__":
    main()
