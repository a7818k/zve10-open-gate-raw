"""E8135. Stock mode staging and P2S wire payloads up to the LIRO wait."""

import csv
import hashlib
from pathlib import Path
import struct
import unittest

from unicorn import UC_HOOK_CODE, UC_HOOK_MEM_WRITE, UC_MEM_WRITE
from unicorn import arm_const as arm

from src.a6400.sensor.imx284_p2s import IMX284_MODE_TO_COL, decode_p2s_frame
from tests import test_dfeout_driver_banks as banks


class SensorModeBursts(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        banks.DriverBanks.setUpClass()

    def replay(self, mode, selector):
        run = banks.DriverBanks()
        run.setUp()
        vm = run.vm
        controller = 0x641E42A4
        def words(va, count=1):
            return struct.unpack(f"<{count}I", vm.mem_read(va,4*count))
        self.assertEqual(words(controller),(0x644FB4A0,))
        self.assertEqual(words(0x644FB4A0+0x100),(0x6378E901,))
        self.assertEqual(words(0x644FB4A0+0x44),(0x6379093D,))
        self.assertEqual(bytes(vm.mem_read(0x63EF94D8,19)),bytes(IMX284_MODE_TO_COL))
        table, = words(0x645A45BC)
        self.assertEqual(table,0x6452D3A4)
        self.assertEqual(words(table+20*125),(0,))
        expected = [(words(table+20*i)[0],vm.mem_read(table+20*i+4+IMX284_MODE_TO_COL[mode],1)[0])
                    for i in range(125)]
        staging = []
        def record(uc, _kind, address, width, value, _data):
            if uc.reg_read(arm.UC_ARM_REG_PC) == 0x6378E918:
                staging.append((address,width,value))
        hook = vm.hook_add(UC_HOOK_MEM_WRITE,record,begin=0x64000000,end=0x645FFFFF)
        vm.ctl_flush_tb()
        run.call(0x6378E900,controller,mode)
        vm.hook_del(hook)
        self.assertEqual(staging,[(address,1,value) for address,value in expected])
        self.assertEqual(run.io,[])
        send, = words(0x645A4234)
        self.assertEqual(send,0x6452DE74)
        send_list = words(send,125)
        self.assertEqual(send_list[-1],0)
        staged_rows = [struct.unpack("<HB",vm.mem_read(ptr,3)) for ptr in send_list[:-1]]
        expected_wire = []
        def snapshot(uc, *_):
            self.assertEqual(uc.reg_read(arm.UC_ARM_REG_R2),send)
            expected_wire.extend(struct.unpack("<HB",uc.mem_read(ptr,3)) for ptr in send_list[:-1])
        vm.hook_add(UC_HOOK_CODE,snapshot,begin=0x63CDEA1A,end=0x63CDEA1A)
        self.assertEqual(words(controller+0x288,3),(0x10,0x20,1))
        # The stock object selects bank 1. Two control cases vary the channel field.
        if selector != 1:
            vm.mem_write(controller+0x290,struct.pack("<I",selector))
        vm.mem_write(controller+0x128, bytes([mode]))
        calls = []
        vm.hook_add(UC_HOOK_CODE, lambda uc, *_: calls.append(
            (uc.reg_read(arm.UC_ARM_REG_R1),uc.reg_read(arm.UC_ARM_REG_R2))),
            begin=0x6378B544,end=0x6378B544)
        vm.hook_add(UC_HOOK_CODE,lambda uc,*_: uc.emu_stop(),begin=0x00123BF4,end=0x00123BF4)
        vm.ctl_flush_tb()
        run.harness._call_raw(vm,0x6379093D,controller)
        self.assertEqual(vm.reg_read(arm.UC_ARM_REG_PC),0x00123BF4)
        self.assertEqual((run.external,run.service),([],[]))
        self.assertEqual(calls,[(251,selector),(45,selector)])
        mif = [(a,v) for site,op,a,width,v in run.io
               if op == UC_MEM_WRITE and 0xF3122000 <= a < 0xF3124000]
        if mode == 16:
            self.assertEqual(mif,[(page+off,0) for page in (0xF3122000,0xF3123000)
                                  for off in (0x130,0x138,0x148,0x160,0x160,0x144)])
            self.assertEqual([(a,v) for _,op,a,_,v in run.io
                              if op == UC_MEM_WRITE and 0xFC0A3200 <= a <= 0xFC0A3208],
                             [(0xFC0A3200,0),(0xFC0A3204,1),(0xFC0A3208,0x76543210)])
        stores = [(a,width,v) for site,op,a,width,v in run.io if site == 0x6378B562 and op == UC_MEM_WRITE]
        start = {1:0xFC088340,4:0xFC089340}[selector]
        self.assertEqual([(a,width) for a,width,v in stores],
                         [(start+4*i,4) for length,_sel in calls for i in range(length)])
        wire = bytes(v for _a,_w,v in stores)
        decoded = []
        for start,end,segments in ((0,251,28),(251,296,6)):
            bursts = decode_p2s_frame(wire[start:end])
            self.assertEqual(len(bursts),segments)
            for burst in bursts:
                self.assertEqual(burst.chip_id,0x81)
                decoded.extend((burst.reg_addr+i,b) for i,b in enumerate(burst.data))
        self.assertEqual(decoded,expected_wire)
        self.assertEqual([a for a,_ in staged_rows], [a for a,_ in expected_wire])
        return hashlib.sha256(wire).hexdigest(), sum(before != after for before, after in zip(staged_rows,expected_wire))

    def test_all_mode_columns_and_both_transport_banks(self):
        path = Path(__file__).resolve().parents[1] / "docs/evidence/manifests/8135-dfeout-sensor-wire.csv"
        with path.open() as source:
            receipt = list(csv.DictReader(source))
        self.assertEqual(len(receipt),len(IMX284_MODE_TO_COL))
        per_column = {}
        for mode, col in enumerate(IMX284_MODE_TO_COL):
            with self.subTest(mode=mode,col=col):
                digest, changes = self.replay(mode,1)
                row = receipt[mode]
                self.assertEqual((int(row["mode"]), int(row["column"])), (mode,col))
                self.assertEqual((int(row["changed_send_rows"]), row["sha256_296_payload_bytes"]), (changes,digest))
                self.assertEqual(digest,per_column.setdefault(col,digest))
                if mode in (0,16):
                    self.assertEqual(self.replay(mode,4),(digest,changes))
        self.assertEqual(len(per_column),13)
