#!/usr/bin/env python3
"""Bring the camera onto Wi-Fi and start the RAM-only TCP debugger, with the secret kept off git.

The credentials live in ``.secrets/camera_wifi.env`` (git-ignored), one ``KEY=value`` per line::

    SSID=<network name>
    PSK=<WPA passphrase>

``up`` reads that file, writes ``/tmp_bt/wifi/wpa.conf`` on the camera over the USB debugger
(``chmod 600``), runs the existing RAM-only ``/tmp_bt/wifi_sta.sh up`` detached, waits for
``WIFI_STA_DONE``, deletes ``wpa.conf`` again (wpa_supplicant has already read it), starts
``/tmp_bt/tcp_debugd`` when it is not running, and checks the debugger over TCP. Everything stays in
``/tmp_bt`` (tmpfs). Nothing touches ``/setting``, flash or SD. The passphrase is never printed or
logged on the host.

``status`` prints the lease and debugger state. ``down`` stops ``tcp_debugd`` and runs
``wifi_sta.sh down``.

Usage (repository root, host Python with the USB packages)::

    python -m tools.camera_wifi_debugger up
    python -m tools.camera_wifi_debugger status
    python -m tools.camera_wifi_debugger down
"""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools import camera_debugger as cd  # noqa: E402

SECRET = ROOT / ".secrets" / "camera_wifi.env"
#: RAM-only helpers copied from the camera's /tmp_bt (artifacts/ is git-ignored); a power cycle clears /tmp_bt
BACKUP = ROOT / "artifacts" / "hardware" / "camera-tmp_bt-backup-20261129"
DEPLOY = {"wifi_sta.sh": "/tmp_bt/wifi_sta.sh", "wlan_gpio": "/tmp_bt/wlan_gpio", "tcp_debugd": "/tmp_bt/tcp_debugd"}
WPA_CONF = "/tmp_bt/wifi/wpa.conf"
UP_LOG = "/tmp_bt/wifi/up.log"
PORT = 4640


def load_secret(path: Path = SECRET) -> tuple[str, str]:
    if not path.is_file():
        raise SystemExit(f"missing {path.relative_to(ROOT)}; create it with SSID= and PSK= lines")
    values = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if "=" in line and not line.lstrip().startswith("#"):
            key, value = line.split("=", 1)
            values[key.strip().upper()] = value.strip()
    ssid, psk = values.get("SSID", ""), values.get("PSK", "")
    if not ssid or not 8 <= len(psk) <= 63:
        raise SystemExit(f"{path.relative_to(ROOT)} needs SSID= and an 8-63 character PSK=")
    for text in (ssid, psk):
        if any(c in text for c in '"\\\n\r'):
            raise SystemExit("SSID/PSK must not contain quotes, backslashes or line breaks")
    return ssid, psk


def wpa_conf(ssid: str, psk: str) -> bytes:
    return (f'network={{\n\tssid="{ssid}"\n\tpsk="{psk}"\n\tkey_mgmt=WPA-PSK\n\tscan_ssid=1\n}}\n').encode()


def sh(debugger, command: str) -> str:
    result = debugger.request(cd.OP_EXEC, command.encode())
    return result["payload"].decode(errors="replace")


def lease_ip(debugger) -> str | None:
    text = sh(debugger, "cat /tmp_bt/wifi/lease.env 2>/dev/null")
    match = re.search(r"(?:^|\s)(?:WIFI_IP|ip|IP)=['\"]?(\d+\.\d+\.\d+\.\d+)", text)
    return match.group(1) if match else None


def deploy_missing(debugger) -> None:
    """Restore the RAM-only helpers after a power cycle, from the host backup."""
    for name, remote in DEPLOY.items():
        if sh(debugger, f"ls {remote} 2>/dev/null").strip():
            continue
        local = BACKUP / name
        if not local.is_file():
            raise SystemExit(f"{remote} is missing on the camera and {local} is not available")
        debugger.push(remote, local.read_bytes())
        sh(debugger, f"chmod 700 {remote}")
        print(f"[up] restored {remote} from the host backup")


def driver_wedged(debugger) -> bool:
    """bcmdhd loaded but wlan0 receives nothing: an earlier association died (seen after MSC use)."""
    if "bcmdhd " not in sh(debugger, "grep '^bcmdhd ' /proc/modules || true"):
        return False
    first = sh(debugger, "cat /sys/class/net/wlan0/statistics/rx_packets 2>/dev/null").strip()
    time.sleep(3)
    second = sh(debugger, "cat /sys/class/net/wlan0/statistics/rx_packets 2>/dev/null").strip()
    return first == second


def up(args) -> int:
    ssid, psk = load_secret()
    with cd.connect("auto") as debugger:
        print("[up] camera uptime", sh(debugger, "cat /proc/uptime").split()[0])
        if driver_wedged(debugger):
            print("[up] bcmdhd is loaded but wlan0 receives nothing. Reloading it here could hang the "
                  "kernel, so power-cycle the camera and run 'up' again.")
            return 2
        deploy_missing(debugger)
        sh(debugger, "mkdir -p /tmp_bt/wifi && chmod 700 /tmp_bt/wifi")
        debugger.push(WPA_CONF, wpa_conf(ssid, psk))
        sh(debugger, f"chmod 600 {WPA_CONF}")
        print(f"[up] wpa.conf written for SSID {ssid!r} (passphrase not shown)")
        sh(debugger, f"sh /tmp_bt/wifi_sta.sh up {args.power} >{UP_LOG} 2>&1 &")
        deadline, state = time.time() + args.timeout, "pending"
        while time.time() < deadline:
            time.sleep(2)
            log = sh(debugger, f"cat {UP_LOG} 2>/dev/null")
            if "WIFI_STA_DONE" in log:
                state = "done"
                break
            if "WIFI_STA_FAIL" in log:
                state = "fail"
                break
        sh(debugger, f"rm -f {WPA_CONF}")
        print(f"[up] wifi_sta: {state}; wpa.conf removed from the camera")
        if state != "done":
            print(sh(debugger, f"cat {UP_LOG} 2>/dev/null")[-1500:])
            return 1
        ip = lease_ip(debugger)
        print(f"[up] lease ip {ip}")
        running = sh(debugger, "ps | grep '[t]cp_debugd' || true").strip()
        if not running:
            sh(debugger, f"/tmp_bt/tcp_debugd {PORT} </dev/null >/tmp_bt/tcp_debugd.log 2>&1 &")
            for _ in range(5):
                time.sleep(1)
                if "TCP_DEBUGD_READY" in sh(debugger, "cat /tmp_bt/tcp_debugd.log 2>/dev/null"):
                    break
        print("[up] tcp_debugd:", sh(debugger, "ps | grep '[t]cp_debugd' || true").strip() or "not running")
    if not ip:
        return 1
    with cd.connect("tcp", host=ip, port=PORT) as tcp:
        print("[up] TCP debugger answers; uptime", sh(tcp, "cat /proc/uptime").split()[0])
    print(f"[up] use: python tools/camera_debugger.py --host {ip} ...  (or set A6400_DEBUG_HOST={ip})")
    return 0


def status(_args) -> int:
    with cd.connect("auto") as debugger:
        print("lease:", lease_ip(debugger))
        print("tcp_debugd:", sh(debugger, "ps | grep '[t]cp_debugd' || true").strip() or "not running")
        print("wpa.conf present:", bool(sh(debugger, f"ls {WPA_CONF} 2>/dev/null").strip()))
    return 0


def down(_args) -> int:
    with cd.connect("auto") as debugger:
        sh(debugger, "for p in $(ps | grep '[t]cp_debugd' | awk '{print $1}'); do kill $p; done")
        sh(debugger, f"rm -f {WPA_CONF}; sh /tmp_bt/wifi_sta.sh down >/tmp_bt/wifi/down.log 2>&1 &")
        print("[down] tcp_debugd stopped; wifi_sta.sh down started")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    sub = parser.add_subparsers(dest="cmd", required=True)
    p_up = sub.add_parser("up")
    p_up.add_argument("--power", choices=("low", "high"), default="high")
    p_up.add_argument("--timeout", type=int, default=60)
    sub.add_parser("status")
    sub.add_parser("down")
    args = parser.parse_args(argv)
    return {"up": up, "status": status, "down": down}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
