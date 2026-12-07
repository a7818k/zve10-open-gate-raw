# E8551 — Scalar parameter imports used by libObj.so

2026-12-02. The ILCE-6400 v2.00 application imports nine pairs of MWF scalar parameter accessors. All nine setters store the supplied 32-bit argument word at offset zero. The getters interpret the field differently by type. In particular, a plain char reads as unsigned on this build, and the Boolean getter tests the full word. **18 O9R imports advance from LOCATED to DECOMPILED.** [Per-symbol receipts](../libobj-map/O9R-typed-parameter-imports.jsonl)

## Parameter representation

These are the observable machine-level effects on a valid parameter object. At provider entry r0 points to the object. SetValue receives its scalar in r1. The linked receipts leave the receiver address in r0 after the store. A C++ source-level setter return type cannot be inferred from that residual register value. For GetValue the result is in r0. The width in the table describes the value returned to the caller. It does not specify the opcode used to load that value.

| MWF type ID | Value type | GetValue result from the field at +0 |
| ---: | --- | --- |
| 1 | bool | Zero if the 32-bit word is zero, one otherwise |
| 2 | char | Low byte, zero-extended |
| 3 | signed char | Low byte, sign-extended |
| 4 | unsigned char | Low byte, zero-extended |
| 5 | short | Low 16 bits, sign-extended |
| 6 | unsigned short | Low 16 bits, zero-extended |
| 7 | int | Full word |
| 8 | unsigned int | Full word |
| 9 | void pointer | Full 32-bit pointer value |

For example, the word 0x00000100 tests true as a Boolean and reads as zero as a plain char. The low byte 0x80 reads as 0xffffff80 for signed char and 0x00000080 for plain char. These examples follow from the previously proved expressions. They do not require a live camera or a fabricated provider.

## How the evidence identifies the import

E2741 resolved each dependency name. E8518 identified its particular global undefined function slot. E2751 proved 85 complete internal caller paths relevant here against the original linked provider. The current pass checks that the callers only forward the receiver and, for setters, the value. It then attributes the data access and result in the existing linked proof to the called accessor. That attribution requires all of the following.

1. The SQLite import, ELF jump-slot relocation, resolved PLT entry, provider table and historical linked receipt agree on the same symbol. The old ledger's SHA-256 matches the published index. Each chosen row names exactly one PLT call and reports original provider instructions, a path proof, and zero synthesized returns.
2. Each getter caller moves the parameter pointer from r1 to r0. Each setter caller also moves the argument word from r2 to r1. The remaining instructions save and restore the frame and tail-call the import. The provider returns directly to the original caller. The full caller body up to that tail transfer matches the stated instruction sequence. Consequently there is no intervening conversion of either the value written or the result returned.
3. Two new original-code Unicorn runs per caller stop at the final ARM PLT load. The runs check the receiver, setter argument, saved registers, return address, stack and effective GOT slot. Neither the parameter page nor the GOT slot is mapped for these runs. This ensures that any attempt by the caller to touch the parameter or enter the provider would fail. Each published import receipt gives the exact final load PC, slot, ARM PLT address, previous linked-row count and a digest over its contributing historical receipts. The contributing caller PCs and return proofs are in the hash-checked E2751 ledger.

The new runs comprise 136 getter handoffs and 34 setter handoffs. The signed and unsigned 32-bit types have the same machine-level getter operation. Sign-specific behavior is visible for the byte and halfword types. The earlier linked set used libMWF.so SHA-256 `a79dc0d558e6454e31e57ea3b026364be924d0e78c1b6101015125a249f7e274`. Provider execution and output verification come from those archived runs. The present runs reproduce the selected ELF up to its provider boundary. No provider result is supplied, no guest service is emulated, and this pass assigns no SPEC_READY import grades. Object construction, other MWF parameter types and provider instruction addresses remain outside this result. [E2741 provider lookup](2741-libmpr-libobj-import-providers.md) · [E8518 slot identity](8518-libobj-o1a-plt-slot-providers.md) · [E2749 input pins](2749-libmpr-libobj-linked-export-replay.md) · [E2751 original linked runs](2751-libmpr-libobj-linked-internal-row-replay.md)

## Reproduction

The clean upstream base was `2ed054042736695f1dce2ded0bd6491611523475`. CPython 3.15.2, Capstone 5.0.7, pyelftools 0.33, Unicorn 2.1.4 and SQLite 3.54.1. The repository paths and both input SHA-256 values are in the commands. Addresses are ELF virtual addresses at load base zero. Use a fresh ignored directory from the repository root.

```sh
source .venv/bin/activate
UPDATER=firmware/Update_ILCE6400V200.exe
export LIBOBJ=firmware/extracted_a6400/firmware.tar_unpacked/0700_part_image/dev/nflasha15_unpacked/lib/libObj.so
printf '%s  %s\n' ea460cbec5f8b62119630f0a653eeca4f4ffad887670e60c0fd9c0345e6b30a6 "$UPDATER" 60ffd2b0f31f4bc139a7c13a4f62c25cdeb6a531ad5ef35df48471e6e36e88b1 "$LIBOBJ" | shasum -a 256 -c -
OUT=$(mktemp -d artifacts/analysis/typed-parameters.XXXXXX)
python -m tools.research.libobj_indexer build "$LIBOBJ" --out "$OUT/index"
git status --porcelain=v1 --untracked-files=all -- docs/libobj-map
export INDEX="$OUT/index/libobj_map.sqlite"
python -m tools.research.knowledge_map query ParamStd_Template
python -m tools.research.knowledge_map query E2751
awk '/^```python$/{p=1;next} p && /^```$/{exit} p' docs/evidence/8551-libobj-typed-parameter-imports.md > "$OUT/check.py"
PYTHONPATH=. python "$OUT/check.py" > "$OUT/results.jsonl"
cmp "$OUT/results.jsonl" docs/libobj-map/O9R-typed-parameter-imports.jsonl
wc -l "$OUT/results.jsonl"
```

Both input hashes matched. The clean-tree indexing check produced no output. The 18 mangled symbol queries gave no earlier claim for their complete type contracts. The 170 handoff checks passed and the 18 JSONL records reproduced byte for byte. The first dependency in all runs is the libMWF.so accessor named in the row at its recorded stop. No completed case faulted or exhausted the 16-instruction budget.

```python
import hashlib
import json
import os
import sqlite3
from pathlib import Path
from capstone import Cs, CS_ARCH_ARM, CS_MODE_ARM
from tools.research.libobj_abi_replay import Image
from unicorn import Uc, UC_ARCH_ARM, UC_HOOK_CODE, UC_MODE_THUMB
from unicorn import UC_PROT_EXEC, UC_PROT_READ, UC_PROT_WRITE
from unicorn.arm_const import (UC_ARM_REG_R0, UC_ARM_REG_R1, UC_ARM_REG_R2,
    UC_ARM_REG_R7, UC_ARM_REG_LR, UC_ARM_REG_SP, UC_ARM_REG_PC,
    UC_ARM_REG_IP, UC_ARM_REG_CPSR)

root = Path("docs/libobj-map")
im = Image(Path(os.environ["LIBOBJ"]))
db = sqlite3.connect(Path(os.environ["INDEX"]).resolve().as_uri() + "?mode=ro", uri=True)
arm = Cs(CS_ARCH_ARM, CS_MODE_ARM)
arm.detail = True
inventory = json.loads((root / "linked-internal-index.json").read_text())
assert inventory["image_sha256"] == im.sha256
ledger = root / inventory["spec_ready"]["file"]
assert hashlib.sha256(ledger.read_bytes()).hexdigest() == inventory["spec_ready"]["sha256"]
proofs = [json.loads(s) for s in ledger.read_text().splitlines()]
providers = json.loads((root / "import-providers.json").read_text())["providers"]
slots = {r["sym"]: r for line in (root / "plt-slot-providers.jsonl").read_text().splitlines()
         if (r := json.loads(line)).get("defined") is False}
types = (
    ("bool","b","b","boolean",1), ("char","c","c","u8",0x80),
    ("signed char","a","a","s8",0xffffff80), ("unsigned char","h","h","u8",0xff),
    ("short","s","s","s16",0xffff8000), ("unsigned short","t","t","u16",0x8000),
    ("int","i","i","u32",0x80000000), ("unsigned int","j","j","u32",0x80000001),
    ("void*","Pv","S1_","u32",0x20000020),
)
def hx(n):
    return f"0x{n:08x}"

def wrapper_proof(pc, proof, operation, arm_plt):
    # Decode the five or six original instructions through the named PLT veneer.
    opcodes = [("push","{r7, lr}"),("mov","r0, r1"),("add","r7, sp, #0")]
    if operation == "set":
        opcodes.append(("mov","r1, r2"))
    opcodes.extend([("pop.w","{r7, lr}"),("b.w",f"#{arm_plt-4:#x}")])
    block = list(im.md.disasm(im.read(pc,proof["index_size"]),pc,count=len(opcodes)))
    assert [(i.mnemonic,i.op_str) for i in block] == opcodes
    assert proof["own_instruction_count"] == len(block)
    assert proof["provider_instruction_count"] > 0 and proof["paths"] >= 1
    assert "zero synthesized returns" in " ".join(proof["proof"])

def run_handoff(pc, arm_plt, got, word, operation):
    uc = Uc(UC_ARCH_ARM,UC_MODE_THUMB)
    for page in {pc & ~4095, (pc+14) & ~4095, (arm_plt-4) & ~4095, (arm_plt+8) & ~4095}:
        uc.mem_map(page,4096,UC_PROT_READ | UC_PROT_EXEC)
        uc.mem_write(page,im.read(page,4096))
    stack, param = 0x21000800, 0x20000000
    uc.mem_map(stack & ~4095,4096,UC_PROT_READ | UC_PROT_WRITE)
    # The caller only forwards this parameter. Its backing page is left unmapped.
    for register, value in ((UC_ARM_REG_R0,0x44444444),(UC_ARM_REG_R1,param),
                            (UC_ARM_REG_R2,word),(UC_ARM_REG_R7,0x77777777),
                            (UC_ARM_REG_SP,stack),(UC_ARM_REG_LR,0x22000001)):
        uc.reg_write(register,value)
    def observe(emu, address, width, _):
        if address == arm_plt+8:
            emu.emu_stop()
    uc.hook_add(UC_HOOK_CODE,observe)
    uc.emu_start(pc | 1,0,count=16)
    assert uc.reg_read(UC_ARM_REG_PC) == arm_plt+8
    assert uc.reg_read(UC_ARM_REG_CPSR) & 0x20 == 0
    assert uc.reg_read(UC_ARM_REG_R0) == param
    if operation == "set":
        assert uc.reg_read(UC_ARM_REG_R1) == word
    assert (uc.reg_read(UC_ARM_REG_R7),uc.reg_read(UC_ARM_REG_SP),
            uc.reg_read(UC_ARM_REG_LR)) == (0x77777777,stack,0x22000001)
    load = next(arm.disasm(im.read(arm_plt+8,4),arm_plt+8))
    assert load.mnemonic == "ldr" and load.op_str.startswith("pc, [ip,")
    assert uc.reg_read(UC_ARM_REG_IP) + load.operands[1].mem.disp == got

for type_id,(name,code,arg,effective,test_word) in enumerate(types,1):
    for operation in ("get","set"):
        stem = f"3MWF17ParamStd_TemplateI{code}LNS_5Param4TypeE{type_id}EE"
        symbol = "_ZNK"+stem+"8GetValueEv" if operation == "get" else "_ZN"+stem+"8SetValueE"+arg
        assert db.execute("select domain from imports where symbol=?",(symbol,)).fetchall() == [("O9R",)]
        slot = slots[symbol]
        assert slot["closure"] and slot["prov_def"] and slot["prov"] == providers[symbol] == "libMWF.so"
        got = int(slot["r_offset"],16)
        assert im.symrel[got][:3] == (22,symbol,"SHN_UNDEF")
        rows = [r for r in proofs if len(r["plt_calls"]) == 1 and r["plt_calls"][0]["symbol"] == symbol]
        getter_count = 4 if type_id == 9 else 8
        setter_count = 1 if type_id == 8 else 2
        assert len(rows) == (getter_count if operation == "get" else setter_count)
        expression = f"in r1; ret r0={effective}[r1] (clobbers r12)"
        if operation == "set":
            expression = "in r1,r2; u32[r1]=r2; ret r0=r1, r1=r2 (clobbers r12)"
        elif effective == "boolean":
            expression = "in r1; if u32[r1] != 0 { ret r0=1 (clobbers r12) } else { ret r0=u32[r1] (clobbers r12) }"
        receipts = []
        for proof in rows:
            assert proof["state"] == "SPEC_READY"
            entry = proof["plt_calls"][0]
            assert entry["provider"] == "libMWF.so"
            arm_plt = int(entry["entry"],16)
            assert im.plt[arm_plt]["name"] == symbol and im.plt[arm_plt]["got"] == got
            assert im.plt[arm_plt-4]["arm_stub"] == arm_plt
            assert proof["contract"] == expression + "; stack 8; return by pop pc"
            pc = int(proof["va"],16)
            assert db.execute("select domain from functions where vaddr=?",(pc,)).fetchone() == ("O9R",)
            wrapper_proof(pc,proof,operation,arm_plt)
            for word in (0,test_word):
                run_handoff(pc,arm_plt,got,word,operation)
            receipts.append(proof["receipt_sha256"])
        print(json.dumps(dict(type_id=type_id,value_type=name,operation=operation,symbol=symbol,
            state="DECOMPILED",evidence=["E2741","E8551"],provider="libMWF.so",
            effect=effective if operation=="get" else "store supplied word",field_offset=0,
            import_slot=slot["r_offset"],arm_plt=hx(arm_plt),stop=hx(arm_plt+8),
            linked_rows=len(rows),handoff_runs=2*len(rows),
            linked_receipts_sha256=hashlib.sha256(("\n".join(sorted(receipts))+"\n").encode()).hexdigest()),
            separators=(",",":")))
```
