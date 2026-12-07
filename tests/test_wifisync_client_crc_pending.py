"""The reference client must handle `X-CRC32: pending` on a full /file transfer.

A stub HTTP server plays the camera: it streams the file with `X-CRC32: pending`
and reports the CRC in /manifest, as the real core does once the stream is done.
"""
from __future__ import annotations

import json
import sys
import tempfile
import threading
import unittest
import zlib
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.research.wifisync_client import WifiSyncClient, WifiSyncError  # noqa: E402

DATA = bytes((i * 31 + 7) & 0xFF for i in range(20000))


def make_handler(manifest_crc: str):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            if self.path.startswith("/file/1"):
                self.send_response(200)
                self.send_header("Content-Length", str(len(DATA)))
                self.send_header("X-File-Size", str(len(DATA)))
                self.send_header("X-CRC32", "pending")
                self.send_header("X-File-Name", "DSC00001.JPG")
                self.end_headers()
                self.wfile.write(DATA)
            elif self.path.startswith("/manifest"):
                body = json.dumps({"since": 0, "head": 1, "files": [
                    {"seq_id": 1, "name": "DSC00001.JPG", "ext": "JPG",
                     "size": len(DATA), "mtime": 0, "crc32": manifest_crc}]}).encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
            else:
                self.send_error(404)

    return Handler


class CrcPendingTest(unittest.TestCase):
    def download(self, manifest_crc: str):
        srv = HTTPServer(("127.0.0.1", 0), make_handler(manifest_crc))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        tmp = Path(tempfile.mkdtemp(prefix="wifisync-pending-"))
        client = WifiSyncClient("127.0.0.1", srv.server_address[1], tmp / "out",
                                tmp / "state.json", timeout=5.0)
        dest = tmp / "out" / "DSC00001.JPG"
        return dest, lambda: client.download(1, dest)

    def test_pending_is_verified_against_manifest(self) -> None:
        crc = format(zlib.crc32(DATA) & 0xFFFFFFFF, "08x")
        dest, go = self.download(crc)
        info = go()
        self.assertEqual(info["crc32"], crc)
        self.assertEqual(dest.read_bytes(), DATA)

    def test_pending_with_wrong_manifest_crc_is_rejected(self) -> None:
        dest, go = self.download("deadbeef")
        with self.assertRaises(WifiSyncError):
            go()
        self.assertFalse(dest.exists())
        self.assertFalse(dest.with_suffix(dest.suffix + ".part").exists())


if __name__ == "__main__":
    unittest.main()
