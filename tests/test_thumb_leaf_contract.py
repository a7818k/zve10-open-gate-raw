"""Tests for the Thumb-2 leaf contract deriver and its Unicorn replay.

Every fixture is a short function written for this test and assembled by hand
(``clang --target=thumbv7-none-eabi``); none of its bytes come from a firmware
image. Each fixture carries the listing it was written from, and the first
test decodes the bytes again and compares, so a typo in a hex string cannot
silently change what a later test exercises.
"""
from __future__ import annotations

import dataclasses
from pathlib import Path
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research import thumb_leaf_contract as leaf  # noqa: E402
from tools.research import thumb_leaf_replay as replay  # noqa: E402

try:
    import unicorn  # noqa: F401
    HAVE_UNICORN = True
except ImportError:  # pragma: no cover - the replay tests are skipped without it
    HAVE_UNICORN = False

BASE = 0x10000

# name: (hex bytes, instructions reached by recursive descent from the entry)
ACCEPTED = {
    "constant": ("01207047", "movs r0, #1; bx lr"),
    "field_gate": (
        "10b5047f14b10162012010bd002010bd",
        "push {r4, lr}; ldrb r4, [r0, #0x1c]; cbz r4, #0x1000c; str r1, [r0, #0x20]; "
        "movs r0, #1; pop {r4, pc}; movs r0, #0; pop {r4, pc}"),
    "record_copy": (
        "30b5044633b90fc9254607c501202b70207430bd002030bd",
        "push {r4, r5, lr}; mov r4, r0; cbnz r3, #0x10014; ldm r1, {r0, r1, r2, r3}; "
        "mov r5, r4; stm r5!, {r0, r1, r2}; movs r0, #1; strb r3, [r5]; "
        "strb r0, [r4, #0x10]; pop {r4, r5, pc}; movs r0, #0; pop {r4, r5, pc}"),
    "clamp": (
        "10b58842b4bf08460530642888bf642010bd",
        "push {r4, lr}; cmp r0, r1; ite lt; movlt r0, r1; addge r0, #5; cmp r0, #0x64; "
        "it hi; movhi r0, #0x64; pop {r4, pc}"),
    "switch": (
        "10b5012805d0022805d0072805d8002010bd0a2010bd142010bd1e2010bd",
        "push {r4, lr}; cmp r0, #1; beq #0x10012; cmp r0, #2; beq #0x10016; cmp r0, #7; "
        "bhi #0x1001a; movs r0, #0; pop {r4, pc}; movs r0, #0xa; pop {r4, pc}; "
        "movs r0, #0x14; pop {r4, pc}; movs r0, #0x1e; pop {r4, pc}"),
    "repeated_test": (
        "10b50024012808bf0134022808bf02340a78402a28bf0434204610bd",
        "push {r4, lr}; movs r4, #0; cmp r0, #1; it eq; addeq r4, #1; cmp r0, #2; it eq; "
        "addeq r4, #2; ldrb r2, [r1]; cmp r2, #0x40; it hs; addhs r4, #4; mov r0, r4; "
        "pop {r4, pc}"),
    "fixed_loop": (
        "10b5002340f823100133042bfad110bd",
        "push {r4, lr}; movs r3, #0; str.w r1, [r0, r3, lsl #2]; adds r3, #1; cmp r3, #4; "
        "bne #0x10004; pop {r4, pc}"),
    "stack_spill": (
        "30b585b004ad05e90e009df80530bdf8062080f82e32a0f83022089c046005b030bd",
        "push {r4, r5, lr}; sub sp, #0x14; add r5, sp, #0x10; stmdb r5, {r1, r2, r3}; "
        "ldrb.w r3, [sp, #5]; ldrh.w r2, [sp, #6]; strb.w r3, [r0, #0x22e]; "
        "strh.w r2, [r0, #0x230]; ldr r4, [sp, #0x20]; str r4, [r0]; add sp, #0x14; "
        "pop {r4, r5, pc}"),
    "bitfields": (
        "10b50468c4f3021261f30f246ff3010404600bb2c9b2a2fb030101fb0230b0fa80f203ba10bd",
        "push {r4, lr}; ldr r4, [r0]; ubfx r2, r4, #4, #3; bfi r4, r1, #8, #8; "
        "bfc r4, #0, #2; str r4, [r0]; sxth r3, r1; uxtb r1, r1; umull r0, r1, r2, r3; "
        "mla r0, r1, r2, r3; clz r2, r0; rev r3, r0; pop {r4, pc}"),
    "carry_chain": (
        "30b5441852eb0305601b9141c20828bf0130cb175c42204348bf0230d14268bf043030bd",
        "push {r4, r5, lr}; adds r4, r0, r1; adcs.w r5, r2, r3; subs r0, r4, r5; "
        "sbcs r1, r2; lsrs r2, r0, #3; it hs; addhs r0, #1; asrs r3, r1, #0x1f; "
        "rsbs r4, r3, #0; orrs r0, r4; it mi; addmi r0, #2; cmn r1, r2; it vs; "
        "addvs r0, #4; pop {r4, r5, pc}"),
    "register_shifts": (
        "10b580428840da4040fa01f4cb4128bf01301044204410bd",
        "push {r4, lr}; cmp r0, r0; lsls r0, r1; lsrs r2, r3; asr.w r4, r0, r1; "
        "rors r3, r1; it hs; addhs r0, #1; add r0, r2; add r0, r4; pop {r4, pc}"),
    "literal_global": (
        "10b5024ca368181810bd00bf00004020",
        "push {r4, lr}; ldr r4, [pc, #8]; ldr r3, [r4, #8]; adds r0, r3, r0; pop {r4, pc}"),
    "wide_access": (
        "f0b5d0e90245c1e900548656b0f90270f01951f8043b51f8042f18441044f0bd",
        "push {r4, r5, r6, r7, lr}; ldrd r4, r5, [r0, #8]; strd r5, r4, [r1]; "
        "ldrsb r6, [r0, r2]; ldrsh.w r7, [r0, #2]; adds r0, r6, r7; ldr r3, [r1], #4; "
        "ldr r2, [r1, #4]!; add r0, r3; add r0, r2; pop {r4, r5, r6, r7, pc}"),
    "bit_tests": (
        "10b5446814f4807f02d044f001044460230601d4002010bd012010bd",
        "push {r4, lr}; ldr r4, [r0, #4]; tst.w r4, #0x100; beq #0x10010; "
        "orr r4, r4, #1; str r4, [r0, #4]; lsls r3, r4, #0x18; bmi #0x10018; movs r0, #0; "
        "pop {r4, pc}; movs r0, #1; pop {r4, pc}"),
    "conditional_return": (
        "002808bf704740687047",
        "cmp r0, #0; it eq; bxeq lr; ldr r0, [r0, #4]; bx lr"),
    "junk_after_return": ("0720704700f000f8ffffffff", "movs r0, #7; bx lr"),
    "conditional_load": (
        "002808bf0b68012a01d105207047022a01d10620704707207047",
        "cmp r0, #0; it eq; ldreq r3, [r1]; cmp r2, #1; bne #0x1000e; movs r0, #5; bx lr; "
        "cmp r2, #2; bne #0x10016; movs r0, #6; bx lr; movs r0, #7; bx lr"),
}

# name: (hex bytes, rejection reason)
REJECTED = {
    "call": ("10b500f001f810bd7047", "call"),
    "indirect_call": ("10b5984710bd", "call"),
    "indirect_branch": ("1847", "indirect-branch"),
    "table_branch": ("dfe800f001027047", "indirect-branch"),
    "load_pc": ("d0f800f0", "indirect-branch"),
    "supervisor_call": ("01df7047", "svc"),
    "status_read": ("eff300807047", "system-or-coprocessor"),
    "coprocessor": ("00ee100a7047", "system-or-coprocessor"),
    "counted_loop": ("10b5002340f8231001339342fad110bd", "step-budget"),
    "entry_flags": ("80b518bf012080bd", "entry-flags-read"),
    "non_argument_input": ("80b5204680bd", "non-argument-input"),
    "callee_saved_clobber": ("01247047", "callee-saved-clobbered"),
    "wrong_return_slot": ("10b500bd", "return-target-not-lr"),
    "stack_imbalance": ("10b47047", "stack-imbalance"),
}

EXPECTED_CONTRACTS = {
    "constant": "in none; ret r0=1; stack 0; return by bx lr",
    "field_gate": ("in r0,r1; if u8[r0+0x1c] == 0 { ret r0=0 } else { u32[r0+0x20]=r1; "
                   "ret r0=1 }; stack 8; return by pop pc"),
    # The four words are read before the first write, so the three that are
    # used after it are named; the first is still current where it is stored.
    "record_copy": ("in r0,r1,r3; if r3 != 0 { ret r0=0 } else { t1=u32[r1+4]; t2=u32[r1+8]; "
                    "t3=u32[r1+0xc]; u32[r0]=u32[r1]; u32[r0+4]=t1; u32[r0+8]=t2; "
                    "u8[r0+0xc]=t3 & 0xff; u8[r0+0x10]=1; ret r0=1, r1=t1 (clobbers r2,r3) }; "
                    "stack 12; return by pop pc"),
    "clamp": ("in r0,r1; if r0 <s r1 { if r1 >u 0x64 { ret r0=0x64 } else { ret r0=r1 } } "
              "else { if (r0+5) >u 0x64 { ret r0=0x64 } else { ret r0=r0+5 } }; stack 8; "
              "return by pop pc"),
    "fixed_loop": ("in r0,r1; u32[r0]=r1; u32[r0+4]=r1; u32[r0+8]=r1; u32[r0+0xc]=r1; "
                   "ret r0=r0 (clobbers r3); stack 8; return by pop pc"),
    "stack_spill": ("in r0,r1; u8[r0+0x22e]=(r1 >> 8) & 0xff; u16[r0+0x230]=r1 >> 16; "
                    "u32[r0]=u32[sp]; ret r0=r0 (clobbers r2,r3); stack 32; "
                    "return by pop pc"),
    "literal_global": ("in r0; ret r0=r0+u32[0x20400008] (clobbers r3); stack 8; "
                       "return by pop pc"),
    "conditional_return": ("in r0; if r0 == 0 { ret r0=r0 } else { ret r0=u32[r0+4] }; "
                           "stack 0; return by bx lr"),
    "bit_tests": ("in r0; t0=u32[r0+4]; if (t0 & 0x100) == 0 { if (t0 & 0x80) != 0 "
                  "{ ret r0=1 (clobbers r3) } else { ret r0=0 (clobbers r3) } } else "
                  "{ u32[r0+4]=t0 | 1; if ((t0 | 1) & 0x80) != 0 "
                  "{ ret r0=1 (clobbers r3) } else { ret r0=0 (clobbers r3) } }; stack 8; "
                  "return by pop pc"),
}

EXPECTED_PATHS = {"constant": 1, "field_gate": 2, "record_copy": 2, "clamp": 4, "switch": 4,
                  "repeated_test": 6, "fixed_loop": 1, "stack_spill": 1, "bit_tests": 4,
                  "conditional_return": 2}


def image_of(hex_bytes: str, padding: int = 8) -> tuple[leaf.CodeImage, int]:
    code = bytes.fromhex(hex_bytes)
    return leaf.CodeImage(code + bytes(padding), BASE), BASE + len(code)


def derive(name: str) -> leaf.Contract:
    image, end = image_of(ACCEPTED[name][0])
    return leaf.derive(image, BASE, end)


class DecoderBoundaryTests(unittest.TestCase):
    def test_every_fixture_decodes_to_its_listing(self) -> None:
        for name, (hex_bytes, listing) in ACCEPTED.items():
            image, end = image_of(hex_bytes)
            body = leaf.decode_body(image, BASE, end)
            decoded = "; ".join(body.insns[pc].text for pc in sorted(body.insns))
            self.assertEqual(decoded, listing, name)

    def test_it_block_is_decoded_as_one_unit(self) -> None:
        image, end = image_of(ACCEPTED["clamp"][0])
        body = leaf.decode_body(image, BASE, end)
        members = {pc: insn for pc, insn in body.insns.items() if insn.it_member}
        self.assertEqual(sorted(insn.text for insn in members.values()),
                         ["addge r0, #5", "movhi r0, #0x64", "movlt r0, r1"])
        self.assertTrue(all(insn.cc != leaf.AL and not insn.setflags
                            for insn in members.values()))
        # The same halfword decoded on its own is an unconditional, flag-setting
        # instruction: a sweep that enters an IT block in the middle reads it wrongly.
        alone = leaf.decode_body(leaf.CodeImage(bytes.fromhex("05307047"), BASE), BASE, BASE + 4)
        self.assertEqual(alone.insns[BASE].text, "adds r0, #5")
        self.assertTrue(alone.insns[BASE].setflags)

    def test_it_member_conditions_follow_the_mask(self) -> None:
        self.assertEqual(leaf.it_block_length(0xBF08), 1)            # it eq
        self.assertEqual(leaf.it_member_conditions(0xBFB4), [12, 11])  # ite lt
        self.assertEqual(leaf.it_member_conditions(0xBF06), [1, 1, 2])  # itte eq
        self.assertEqual(leaf.it_block_length(0xBF00), 0)            # nop is not IT

    def test_bytes_after_the_return_are_never_decoded(self) -> None:
        image, end = image_of(ACCEPTED["junk_after_return"][0])
        body = leaf.decode_body(image, BASE, end)
        self.assertEqual(sorted(body.insns), [BASE, BASE + 2])
        self.assertEqual(body.returns, (BASE + 2,))
        # A linear sweep of the same bytes would meet the BL at +4.
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(image, BASE + 4, end)
        self.assertEqual(caught.exception.reason, "call")

    def test_literal_pool_is_read_not_decoded(self) -> None:
        contract = derive("literal_global")
        self.assertEqual(contract.literals, ((BASE + 12, 4),))
        self.assertNotIn(BASE + 12, contract.body.insns)
        self.assertEqual(contract.body.body_end, BASE + 10)

    def test_branch_target_outside_the_bound_is_rejected(self) -> None:
        code = bytes.fromhex("002802d0704700bf00bf7047")  # beq reaches +0xa
        image = leaf.CodeImage(code, BASE)
        self.assertEqual(len(leaf.decode_body(image, BASE, BASE + 12).insns), 4)
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(image, BASE, BASE + 10)
        self.assertEqual(caught.exception.reason, "target-outside-body")

    def test_instruction_crossing_the_bound_is_rejected(self) -> None:
        code = bytes.fromhex("01204ff480507047")  # movs; mov.w (4 bytes); bx lr
        image = leaf.CodeImage(code, BASE)
        self.assertEqual(len(leaf.decode_body(image, BASE, BASE + 8).insns), 3)
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(image, BASE, BASE + 4)
        self.assertEqual(caught.exception.reason, "undecodable")

    def test_branch_into_an_it_block_is_rejected(self) -> None:
        code = bytes.fromhex("002801d000290cbf012002207047")  # beq lands on the moveq
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(leaf.CodeImage(code, BASE), BASE, BASE + len(code))
        self.assertEqual(caught.exception.reason, "target-inside-it-block")

    def test_odd_entry_and_missing_bytes_are_rejected(self) -> None:
        image, end = image_of(ACCEPTED["constant"][0], padding=0)
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(image, BASE + 1, end)
        self.assertEqual(caught.exception.reason, "odd-entry")
        with self.assertRaises(leaf.Reject) as caught:
            leaf.decode_body(image, BASE, end + 16)
        self.assertEqual(caught.exception.reason, "outside-image")

    def test_direct_call_sites_walk_past_calls_only_by_control_flow(self) -> None:
        code = bytes.fromhex("10b500f002f8013010bd10b5406810bd")
        image = leaf.CodeImage(code, BASE)
        self.assertEqual(leaf.direct_call_sites(image, BASE, BASE + 10), {BASE + 2: BASE + 10})
        self.assertEqual(leaf.direct_call_sites(image, BASE + 10, BASE + 16), {})


class PathEnumerationTests(unittest.TestCase):
    def test_path_counts(self) -> None:
        for name, expected in EXPECTED_PATHS.items():
            contract = derive(name)
            self.assertEqual(len(contract.paths), expected, name)
            self.assertEqual(len(contract.leaf_paths()), expected, name)

    def test_contradictory_side_is_pruned_not_counted(self) -> None:
        contract = derive("repeated_test")
        # r0 == 1 and r0 == 2 cannot both hold: 3 x 2 paths, not 2 x 2 x 2.
        self.assertEqual(contract.pruned, 1)
        self.assertEqual(len(contract.paths), 6)

    def test_feasibility_is_exact_for_one_term_against_constants(self) -> None:
        x = ("in", "r0")
        eq1, eq2 = leaf.eq(x, leaf.const(1)), leaf.eq(x, leaf.const(2))
        below5 = leaf.ult(x, leaf.const(5))
        self.assertTrue(leaf.feasible([(eq1, True), (eq2, False)]))
        self.assertFalse(leaf.feasible([(eq1, True), (eq2, True)]))
        self.assertFalse(leaf.feasible([(below5, True), (leaf.eq(x, leaf.const(9)), True)]))
        self.assertTrue(leaf.feasible([(below5, False), (leaf.eq(x, leaf.const(9)), True)]))
        negative = leaf.slt(x, leaf.const(0))
        self.assertFalse(leaf.feasible([(negative, True), (below5, True)]))
        byte = ("ld", 0, 1)
        self.assertFalse(leaf.feasible([(leaf.eq(byte, leaf.const(0x100)), True)]))
        # A comparison of two terms is not decided here: it stays feasible.
        other = leaf.eq(x, ("in", "r1"))
        self.assertTrue(leaf.feasible([(other, True), (other, False)]))

    def test_constant_trip_loop_unrolls_and_counted_loop_is_rejected(self) -> None:
        contract = derive("fixed_loop")
        self.assertEqual(contract.body.backward_branches, 1)
        self.assertEqual(leaf.shape(contract), "setter+loop")
        image, end = image_of(REJECTED["counted_loop"][0])
        with self.assertRaises(leaf.Reject) as caught:
            leaf.derive(image, BASE, end)
        self.assertEqual(caught.exception.reason, "step-budget")

    def test_path_budget_is_enforced(self) -> None:
        image, end = image_of(ACCEPTED["repeated_test"][0])
        with self.assertRaises(leaf.Reject) as caught:
            leaf.derive(image, BASE, end, leaf.Limits(max_paths=4))
        self.assertEqual(caught.exception.reason, "path-budget")


class ContractDerivationTests(unittest.TestCase):
    def test_rendered_contracts(self) -> None:
        for name, expected in EXPECTED_CONTRACTS.items():
            self.assertEqual(leaf.render(derive(name)), expected, name)

    def test_shapes(self) -> None:
        expected = {"constant": "constant", "field_gate": "update+branch", "clamp":
                    "arithmetic+branch", "literal_global": "getter", "stack_spill": "update",
                    "repeated_test": "getter+branch"}
        for name, shape in expected.items():
            self.assertEqual(leaf.shape(derive(name)), shape, name)

    def test_inputs_stack_and_literals_are_recorded(self) -> None:
        contract = derive("stack_spill")
        self.assertEqual(contract.inputs, ("r0", "r1"))
        self.assertEqual(contract.stack_bytes, 32)
        # r2 and r3 are spilled and never read back into anything visible.
        self.assertEqual([size for _address, size in contract.loads], [4])

    def test_expression_normal_forms(self) -> None:
        r0, r1 = ("in", "r0"), ("in", "r1")
        self.assertEqual(leaf.add(leaf.add(r0, leaf.const(4)), leaf.const(4)),
                         ("sum", 8, ((r0, 1),)))
        self.assertEqual(leaf.sub(leaf.add(r0, r1), r1), r0)
        self.assertEqual(leaf.lsr(leaf.shl(r0, 24), 24), ("and", r0, leaf.const(0xFF)))
        self.assertEqual(leaf.asr(leaf.shl(r0, 16), 16), ("sx", 16, r0))
        self.assertEqual(leaf.eq(leaf.sub(r0, leaf.const(5)), leaf.const(0)),
                         ("eq", r0, leaf.const(5)))
        self.assertEqual(leaf.and_(("ld", 0, 1), leaf.const(0xFF)), ("ld", 0, 1))
        self.assertEqual(leaf.ult(("ld", 0, 1), leaf.const(0x100)), leaf.const(1))

    def test_walk_follows_the_tree_on_concrete_inputs(self) -> None:
        contract = derive("field_gate")
        inputs = {name: 0 for name in leaf.GENERAL}
        inputs.update(r0=0x20008000, r1=0x1234, sp=replay.STACK_TOP, lr=replay.RETURN_ADDRESS | 1,
                      flag_n=0, flag_z=0, flag_c=0, flag_v=0)
        zero = replay.walk(contract, inputs, {0: 0}, lambda _address: 0xAA)
        self.assertEqual((zero.regs["r0"], [event[:3] for event in zero.events
                                            if event[0] == "W" and event[1] < 0x70000000]),
                         (0, []))
        set_ = replay.walk(contract, inputs, {0: 3}, lambda _address: 0xAA)
        self.assertEqual(set_.regs["r0"], 1)
        self.assertIn(("W", 0x20008020, 4, 0x1234), set_.events)
        self.assertEqual(set_.initial, {0x2000801C: 3})

    def test_walk_skips_a_pointer_into_the_private_frame(self) -> None:
        contract = derive("field_gate")
        inputs = {name: 0 for name in leaf.GENERAL}
        inputs.update(r0=replay.STACK_TOP - 0x20, sp=replay.STACK_TOP, lr=replay.RETURN_ADDRESS | 1,
                      flag_n=0, flag_z=0, flag_c=0, flag_v=0)
        with self.assertRaises(replay.Skip) as caught:
            replay.walk(contract, inputs, {}, lambda _address: 0)
        self.assertEqual(caught.exception.reason, "frame-alias")


class DisqualificationTests(unittest.TestCase):
    def test_rejection_reasons(self) -> None:
        for name, (hex_bytes, reason) in REJECTED.items():
            image, end = image_of(hex_bytes)
            with self.assertRaises(leaf.Reject, msg=name) as caught:
                leaf.derive(image, BASE, end)
            self.assertEqual(caught.exception.reason, reason, name)

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_a_wrong_contract_is_a_replay_mismatch(self) -> None:
        image, end = image_of(ACCEPTED["field_gate"][0])
        contract = leaf.derive(image, BASE, end)
        wrong_result = contract.paths[0]
        wrong_result.regs = dict(wrong_result.regs, r0=leaf.const(2))
        with self.assertRaises(leaf.Reject) as caught:
            replay.prove(image, BASE, end, seed=1, contract=contract)
        self.assertEqual(caught.exception.reason, "replay-mismatch")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_a_wrong_store_is_a_replay_mismatch(self) -> None:
        image, end = image_of(ACCEPTED["field_gate"][0])
        contract = leaf.derive(image, BASE, end)
        side = contract.tree.end.if_false
        store = next(event for event in side.events if event.kind == "W" and not event.frame)
        side.events[side.events.index(store)] = dataclasses.replace(
            store, address=leaf.add(store.address, leaf.const(4)))
        with self.assertRaises(leaf.Reject) as caught:
            replay.prove(image, BASE, end, seed=1, contract=contract)
        self.assertEqual(caught.exception.reason, "replay-mismatch")

    @unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
    def test_a_missing_path_is_not_a_proof(self) -> None:
        image, end = image_of(ACCEPTED["field_gate"][0])
        contract = leaf.derive(image, BASE, end)
        # Make the taken side demand a byte equal to 0x100: no input reaches it.
        contract.tree.end.predicate = leaf.lnot(("eq", ("ld", 0, 1), leaf.const(0x100)))
        with self.assertRaises(leaf.Reject) as caught:
            replay.prove(image, BASE, end, seed=1, contract=contract)
        self.assertIn(caught.exception.reason, ("path-not-witnessed", "replay-mismatch"))


@unittest.skipUnless(HAVE_UNICORN, "unicorn is not installed")
class ReplayTests(unittest.TestCase):
    def test_every_accepted_fixture_is_proven(self) -> None:
        for name, (hex_bytes, _listing) in ACCEPTED.items():
            image, end = image_of(hex_bytes)
            proof = replay.prove(image, BASE, end, seed=7, random_cases=24)
            receipt = proof.receipt
            self.assertTrue(all(receipt["cases_per_path"]), name)
            self.assertEqual(receipt["instructions_executed"], len(proof.contract.body.insns),
                             name)
            if name in EXPECTED_CONTRACTS:
                self.assertEqual(proof.text, EXPECTED_CONTRACTS[name])

    def test_receipt_is_deterministic(self) -> None:
        image, end = image_of(ACCEPTED["clamp"][0])
        first = replay.prove(image, BASE, end, seed=3, random_cases=16)
        second = replay.prove(image, BASE, end, seed=3, random_cases=16)
        self.assertEqual(first.receipt_sha256, second.receipt_sha256)
        other = replay.prove(image, BASE, end, seed=4, random_cases=16)
        self.assertNotEqual(first.receipt["vectors_sha256"], other.receipt["vectors_sha256"])

    def test_comparison_boundaries_are_exercised(self) -> None:
        image, end = image_of(ACCEPTED["switch"][0])
        receipt = replay.prove(image, BASE, end, seed=5, random_cases=8).receipt
        self.assertEqual(receipt["comparison_sites"], 3)
        # r0 == 1, r0 == 2 and r0 >u 7: on, just below and just above each constant,
        # except "just below" for == 2, which is the == 1 path.
        self.assertEqual(receipt["comparison_boundary_hits"], 8)
        self.assertEqual(receipt["cases"]["path"], 4)

    def test_stale_unicorn_itstate_is_cleared_not_trusted(self) -> None:
        # A load inside an IT block makes Unicorn 2.1.4 leave CPSR.IT set after
        # the block; without the repair the first instruction of the next
        # translation block (the second cmp) is skipped and the replay differs.
        image, end = image_of(ACCEPTED["conditional_load"][0])
        proof = replay.prove(image, BASE, end, seed=11, random_cases=32)
        self.assertEqual(proof.receipt["paths"], 6)
        self.assertGreater(proof.receipt["unicorn_itstate_repairs"], 0)

    def test_replay_runs_only_the_function_bytes(self) -> None:
        image, end = image_of(ACCEPTED["literal_global"][0])
        contract = leaf.derive(image, BASE, end)
        replayer = replay.Replayer(image, contract)
        page = replayer.code[BASE >> 12]
        self.assertEqual(bytes(page[:10]), bytes.fromhex(ACCEPTED["literal_global"][0])[:10])
        self.assertEqual(bytes(page[10:12]), b"\x00\x00")  # the padding nop is not copied
        self.assertEqual(bytes(page[12:16]), bytes.fromhex("00004020"))


if __name__ == "__main__":
    unittest.main()
