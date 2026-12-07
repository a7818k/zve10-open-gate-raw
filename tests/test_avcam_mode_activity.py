"""tools/research/avcam_mode_activity.py: capture comparison and root naming (no camera)."""
import json
from pathlib import Path
import shutil
import unittest

from tools.research import avcam_mode_activity as ma
from tools import camera_wifi_debugger as wifi

FIXTURE = Path(__file__).resolve().parents[1] / "artifacts" / "tests" / "avcam-mode-activity-fixture"


class CompareTests(unittest.TestCase):
    def setUp(self):
        FIXTURE.mkdir(parents=True, exist_ok=True)
        runs = {
            "0-msc": ({"7": 0.0, "9": 2.0}, {"36": (0.0, "liro-36"), "153": (100.0, "tick0")}),
            "1-live": ({"7": 3.0, "9": 2.0}, {"36": (60.0, "liro-36"), "153": (100.0, "tick0")}),
        }
        for label, (tasks, irqs) in runs.items():
            (FIXTURE / f"{label}.json").write_text(json.dumps({
                "label": label, "tasks": {t: {"rate": r} for t, r in tasks.items()},
                "irqs": {i: {"rate": r, "name": n} for i, (r, n) in irqs.items()}}), encoding="utf-8")
        (FIXTURE / "roots.tsv").write_text("kind\tident\tmap_va\n" "task\t7\t0x63d40568\n" "irq\t36\t0x63cc3850\n",
                                           encoding="utf-8")

    def tearDown(self):
        shutil.rmtree(FIXTURE, ignore_errors=True)

    def test_rows_name_roots_and_skip_linux_irqs(self):
        table = ma.compare(FIXTURE, FIXTURE / "roots.tsv", 0.5)
        self.assertIn("| task | 7 | 0x63d40568 | 0.0 | 3.0 |", table)
        self.assertIn("| irq | 36 | 0x63cc3850 | 0.0 | 60.0 |", table)
        self.assertNotIn("| irq | 153 |", table)               # tick0 is Linux, not LIRO


class WifiSecretTests(unittest.TestCase):
    def setUp(self):
        FIXTURE.mkdir(parents=True, exist_ok=True)

    def tearDown(self):
        shutil.rmtree(FIXTURE, ignore_errors=True)

    def test_secret_file_is_validated_and_never_echoed(self):
        path = FIXTURE / "wifi.env"
        path.write_text("SSID=net\nPSK=short\n", encoding="utf-8")
        with self.assertRaises(SystemExit) as ctx:
            self._load(path)
        self.assertNotIn("short", str(ctx.exception))

    def _load(self, path):
        original = wifi.ROOT
        try:
            wifi.ROOT = path.parent
            return wifi.load_secret(path)
        finally:
            wifi.ROOT = original

    def test_wpa_conf_quotes_values(self):
        conf = wifi.wpa_conf("net", "abcdefgh").decode()
        self.assertIn('ssid="net"', conf)
        self.assertIn("key_mgmt=WPA-PSK", conf)


if __name__ == "__main__":
    unittest.main()
