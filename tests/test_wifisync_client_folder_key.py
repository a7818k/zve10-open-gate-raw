"""The reference client keys photos by DCF folder and name.

A card can hold DSC00001.JPG in 100MSDCF and in 101MSDCF. A stub HTTP server
plays the camera and lists both (the manifest names each one's folder). The
client must download both, keep both files, and acknowledge both; keyed by
name alone it skipped the second one, or overwrote the first.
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

from tools.research.wifisync_client import WifiSyncClient  # noqa: E402

PHOTOS = {
    1: ("100MSDCF", bytes((i * 31 + 7) & 0xFF for i in range(20000))),
    2: ("101MSDCF", bytes((i * 17 + 3) & 0xFF for i in range(24000))),
}


def crc_hex(data: bytes) -> str:
    return format(zlib.crc32(data) & 0xFFFFFFFF, "08x")


def make_handler(acked: list[int], with_folder: bool):
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def send_json(self, obj: dict) -> None:
            body = json.dumps(obj).encode()
            self.send_response(200)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            if self.path.startswith("/status"):
                self.send_json({"camera_id": "a6400test", "queue_head": 2})
            elif self.path.startswith("/manifest"):
                since = int(self.path.split("since=")[1])
                files = []
                for seq, (folder, data) in PHOTOS.items():
                    if seq > since:
                        item = {"seq_id": seq, "name": "DSC00001.JPG", "ext": "JPG",
                                "size": len(data), "mtime": 0, "crc32": crc_hex(data)}
                        if with_folder:
                            item["folder"] = folder
                        files.append(item)
                self.send_json({"since": since, "head": 2, "files": files})
            elif self.path.startswith("/file/"):
                folder, data = PHOTOS[int(self.path.rsplit("/", 1)[1])]
                self.send_response(200)
                self.send_header("Content-Length", str(len(data)))
                self.send_header("X-File-Size", str(len(data)))
                self.send_header("X-CRC32", crc_hex(data))
                self.send_header("X-File-Name", "DSC00001.JPG")
                self.end_headers()
                self.wfile.write(data)
            else:
                self.send_error(404)

        def do_POST(self):
            seq = int(self.path.rsplit("/", 1)[1])
            self.rfile.read(int(self.headers.get("Content-Length") or 0))
            acked.append(seq)
            self.send_json({"acked": True, "ack": seq, "head": 2})

    return Handler


class FolderKeyTest(unittest.TestCase):
    def sync(self, with_folder: bool) -> tuple[Path, list[int], dict]:
        acked: list[int] = []
        srv = HTTPServer(("127.0.0.1", 0), make_handler(acked, with_folder))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        tmp = Path(tempfile.mkdtemp(prefix="wifisync-folder-"))
        client = WifiSyncClient("127.0.0.1", srv.server_address[1], tmp / "out",
                                tmp / "state.json", timeout=5.0)
        client.sync_once(verbose=False)
        state = json.loads((tmp / "state.json").read_text(encoding="utf-8"))
        return tmp / "out", acked, state["cameras"]["a6400test"]["files"]

    def test_same_name_in_two_folders_both_kept(self) -> None:
        out, acked, files = self.sync(with_folder=True)
        self.assertEqual(sorted(acked), [1, 2])
        self.assertEqual(sorted(files), ["100MSDCF/DSC00001.JPG", "101MSDCF/DSC00001.JPG"])
        self.assertEqual((out / "DSC00001.JPG").read_bytes(), PHOTOS[1][1])
        self.assertEqual((out / "DSC00001 (101).JPG").read_bytes(), PHOTOS[2][1])
        self.assertEqual(files["101MSDCF/DSC00001.JPG"]["saved"], "DSC00001 (101).JPG")

    def test_second_sync_downloads_nothing_again(self) -> None:
        acked: list[int] = []
        srv = HTTPServer(("127.0.0.1", 0), make_handler(acked, True))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        self.addCleanup(srv.shutdown)
        tmp = Path(tempfile.mkdtemp(prefix="wifisync-folder-"))
        client = WifiSyncClient("127.0.0.1", srv.server_address[1], tmp / "out",
                                tmp / "state.json", timeout=5.0)
        self.assertEqual(len(client.sync_once(verbose=False)), 2)
        # The camera lists both again (as after an OFF/ON): known by their keys.
        state = json.loads((tmp / "state.json").read_text(encoding="utf-8"))
        state["cameras"]["a6400test"]["ack"] = 0
        (tmp / "state.json").write_text(json.dumps(state), encoding="utf-8")
        again = WifiSyncClient("127.0.0.1", srv.server_address[1], tmp / "out",
                               tmp / "state.json", timeout=5.0)
        self.assertEqual(again.sync_once(verbose=False), [])

    def test_server_without_folders_keeps_name_keys(self) -> None:
        # An older camera does not name the folder: records stay keyed by name
        # (as before), so the second photo of that name is still taken as known.
        _, acked, files = self.sync(with_folder=False)
        self.assertEqual(sorted(files), ["DSC00001.JPG"])
        self.assertEqual(acked, [1])


if __name__ == "__main__":
    unittest.main()
