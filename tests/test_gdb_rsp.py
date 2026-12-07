"""Tests for tools.research.gdb_rsp against an in-process fake RSP stub."""
import socket
import threading
import unittest

from tools.research.gdb_rsp import Rsp, is_error_reply, parse_tid


class FakeStub(threading.Thread):
    """One-connection ack-mode RSP server.  ``step_replies`` are returned for
    successive ``s`` packets; every received payload is recorded in ``log``."""

    def __init__(self, step_replies):
        super().__init__(daemon=True)
        self.srv = socket.socket()
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(1)
        self.port = self.srv.getsockname()[1]
        self.step_replies = list(step_replies)
        self.log = []

    def reply(self, p):
        if p == "p0":
            return "e000000000000000"      # 0xe0: hex starts with 'e', valid data
        if p == "p1":
            return "3412000000000000"
        if p == "p2":
            return "E01"                   # real error packet
        if p == "m1000,4":
            return "e0010203"
        if p == "m2000,4":
            return "E14"
        if p == "qfThreadInfo":
            return "m1,2"
        if p == "qsThreadInfo":
            return "l"
        if p == "s":
            return self.step_replies.pop(0)
        return "OK"

    def run(self):
        conn, _ = self.srv.accept()
        conn.settimeout(5)
        buf = b""
        try:
            while True:
                d = conn.recv(4096)
                if not d:
                    return
                buf += d
                while True:
                    if buf[:1] == b"\x03":
                        buf = buf[1:]
                        self.send(conn, "T02thread:1;")
                        continue
                    i, j = buf.find(b"$"), buf.find(b"#")
                    if i < 0 or j < 0 or len(buf) < j + 3:
                        break
                    p = buf[i + 1:j].decode()
                    buf = buf[j + 3:]
                    conn.sendall(b"+")
                    self.log.append(p)
                    self.send(conn, self.reply(p))
        except OSError:
            pass
        finally:
            conn.close()
            self.srv.close()

    @staticmethod
    def send(conn, payload):
        data = payload.encode()
        conn.sendall(b"$" + data + b"#" + f"{sum(data) & 0xFF:02x}".encode())
        conn.recv(1)  # client ack


class GdbRspTest(unittest.TestCase):
    def connect(self, step_replies=()):
        stub = FakeStub(step_replies)
        stub.start()
        rsp = Rsp.connect("127.0.0.1", stub.port, wait=2)
        self.addCleanup(rsp.close)
        return stub, rsp

    def test_is_error_reply(self):
        self.assertTrue(is_error_reply(None))
        self.assertTrue(is_error_reply("E01"))
        self.assertFalse(is_error_reply("e000000000000000"))
        self.assertFalse(is_error_reply("e0010203"))
        self.assertFalse(is_error_reply("OK"))

    def test_parse_tid(self):
        self.assertEqual(parse_tid("T05thread:2;core:1;"), "2")
        self.assertIsNone(parse_tid("T05"))

    def test_reg_starting_with_e_is_data(self):
        _, rsp = self.connect()
        self.assertEqual(rsp.read_reg(0), 0xE0)
        self.assertEqual(rsp.read_reg(1), 0x1234)
        self.assertEqual(rsp.read_mem(0x1000, 4), bytes.fromhex("e0010203"))

    def test_real_error_is_none(self):
        _, rsp = self.connect()
        self.assertIsNone(rsp.read_reg(2))
        self.assertIsNone(rsp.read_mem(0x2000, 4))

    def test_threads_and_interrupt(self):
        _, rsp = self.connect()
        self.assertEqual(rsp.threads(), ["1", "2"])
        self.assertEqual(rsp.interrupt(), "T02thread:1;")

    def test_step_over_own_thread(self):
        stub, rsp = self.connect(["T05thread:2;"])
        self.assertEqual(rsp.step_over("2"), "T05thread:2;")
        self.assertEqual(stub.log, ["Hc2", "s", "Hc-1"])

    def test_step_over_reports_foreign_stop_and_completes(self):
        stub, rsp = self.connect(["T05thread:1;", "T05thread:2;"])
        foreign = []
        rep = rsp.step_over("2", foreign.append)
        self.assertEqual(foreign, ["T05thread:1;"])
        self.assertEqual(rep, "T05thread:2;")
        self.assertEqual(stub.log, ["Hc2", "s", "Hc2", "s", "Hc-1"])
        self.assertLess(stub.log.index("Hc2"), stub.log.index("s"))

    def test_step_over_gives_up_after_max_foreign(self):
        stub, rsp = self.connect(["T05thread:1;"] * 3)
        foreign = []
        with self.assertRaises(RuntimeError):
            rsp.step_over("2", foreign.append, max_foreign=2)
        self.assertEqual(len(foreign), 3)
        self.assertEqual(stub.log[-1], "Hc-1")


if __name__ == "__main__":
    unittest.main()
