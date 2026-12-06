"""MAC OUI vendor lookup, IEEE OUI file loading, and randomized-MAC detection."""

from __future__ import annotations

import re
from pathlib import Path

from jamfi.capture.models import normalize_mac

# Compact offline fallback for common AP / IoT / client manufacturers.
# Full resolution is available by pointing config `oui_file` at an IEEE oui.txt / manuf dump.
_BUILTIN_OUI: dict[str, str] = {
    # Ubiquiti / UniFi
    "24:5A:4C": "Ubiquiti",
    "70:A7:41": "Ubiquiti",
    "78:8A:20": "Ubiquiti",
    "E4:38:83": "Ubiquiti",
    "F4:92:BF": "Ubiquiti",
    # TP-Link / Omada / Deco
    "50:C7:BF": "TP-Link",
    "60:32:B1": "TP-Link",
    "B0:4E:26": "TP-Link",
    "5C:62:8B": "TP-Link",
    "3C:52:A1": "TP-Link",
    "30:DE:4B": "TP-Link",
    # Cisco / Meraki / Aruba / Ruckus / Netgear / ASUS / D-Link
    "00:18:0A": "Cisco Meraki",
    "E0:CB:BC": "Cisco Meraki",
    "88:15:44": "Cisco Meraki",
    "00:25:45": "Cisco",
    "9C:5A:80": "Cisco",
    "9C:8E:99": "HPE Aruba",
    "94:B4:0F": "HPE Aruba",
    "24:DE:C6": "HPE Aruba",
    "58:C5:CB": "Ruckus",
    "EC:58:EA": "Ruckus",
    "A0:BD:CD": "Netgear",
    "C0:3F:0E": "Netgear",
    "E0:46:9A": "Netgear",
    "04:A1:51": "Netgear",
    "04:D4:C4": "ASUS",
    "2C:4D:54": "ASUS",
    "AC:22:0B": "ASUS",
    "1C:87:2C": "ASUS",
    "B0:EE:7B": "D-Link",
    "C4:A8:1D": "D-Link",
    # Synology / MikroTik / GL.iNet / Xiaomi / Huawei / ZTE / Nokia / Airtel / Jio CPE
    "00:11:32": "Synology",
    "64:00:6A": "Dell",
    "74:AC:B9": "MikroTik",
    "48:8F:5A": "MikroTik",
    "D4:CA:6D": "MikroTik",
    "94:83:C4": "GL.iNet",
    "64:16:66": "Xiaomi",
    "9C:99:A0": "Xiaomi",
    "F8:A4:5F": "Xiaomi",
    "AC:C1:EE": "Xiaomi",
    "D8:49:0B": "Huawei",
    "00:E0:FC": "Huawei",
    "04:C0:6F": "Huawei",
    "34:6B:D3": "ZTE",
    "98:F5:37": "Jio",
    "C8:C9:A3": "Jio",
    # Apple / Samsung / Google / Amazon / Intel / Raspberry Pi
    "A4:83:E7": "Apple",
    "F0:18:98": "Apple",
    "3C:22:FB": "Apple",
    "8C:85:90": "Apple",
    "AC:DE:48": "Apple",
    "BC:D0:74": "Apple",
    "A8:51:AB": "Apple",
    "00:26:08": "Apple",
    "8C:F5:A3": "Samsung",
    "E4:92:FB": "Samsung",
    "84:25:DB": "Samsung",
    "F4:F5:D8": "Google",
    "54:60:09": "Google",
    "1C:F2:9A": "Google",
    "3C:5A:B4": "Google",
    "38:F7:3D": "Amazon",
    "74:C2:46": "Amazon",
    "FC:65:DE": "Amazon",
    "34:D2:70": "Amazon",
    "90:A8:22": "Amazon",
    "7C:5C:F8": "Intel",
    "8C:8D:28": "Intel",
    "A4:C4:94": "Intel",
    "B8:27:EB": "Raspberry Pi",
    "DC:A6:32": "Raspberry Pi",
    "E4:5F:01": "Raspberry Pi",
    # IoT / Smart home
    "24:0A:C4": "Espressif",
    "24:6F:28": "Espressif",
    "30:AE:A4": "Espressif",
    "84:CC:A8": "Espressif",
    "A4:CF:12": "Espressif",
    "DC:4F:22": "Espressif",
    "10:52:1C": "Espressif",
    "5C:CF:7F": "Espressif",
    "D8:F1:5B": "Espressif",
    "68:C6:3A": "Espressif",
    "B4:E6:2D": "Espressif",
    "2C:F4:32": "Espressif",
    "60:01:94": "Espressif",
    "84:F3:EB": "Espressif",
    "70:03:9F": "Espressif",
    "50:02:91": "Espressif",
    "48:E7:29": "Espressif",
    "B0:21:6A": "Espressif",
    "4C:11:AE": "Espressif",
    "40:F5:20": "Espressif",
    "18:FE:34": "Espressif",
    "90:97:D5": "Espressif",
    "98:CD:AC": "Espressif",
    "D0:73:D5": "LIFX",
    "B4:43:0D": "BroadLink",
    "78:0F:77": "BroadLink",
    "34:EA:34": "Hangzhou Gubei (BroadLink)",
    "9C:9D:7E": "Ring",
    "AC:84:C6": "TP-Link Kasa",
    "1C:61:B4": "TP-Link Tapo",
    "5C:E9:31": "TP-Link Tapo",
}


class OUILookup:
    def __init__(self, extra_db: dict[str, str] | None = None) -> None:
        self._db: dict[str, str] = dict(_BUILTIN_OUI)
        if extra_db:
            self._db.update({k.upper(): v for k, v in extra_db.items()})

    @classmethod
    def from_file(cls, path: str | Path | None) -> OUILookup:
        if not path:
            return cls()
        p = Path(path).expanduser()
        if not p.is_file():
            return cls()
        return cls(parse_oui_text(p.read_text(encoding="utf-8", errors="ignore")))

    def lookup(self, mac: str | None) -> str | None:
        norm = normalize_mac(mac)
        if not norm:
            return None
        if is_multicast(norm):
            return "Multicast/Broadcast"
        vendor = self._db.get(norm[:8])
        if is_randomized(norm):
            return f"{vendor} (Randomized MAC)" if vendor else "Randomized MAC"
        return vendor


def is_randomized(mac: str | None) -> bool:
    """Locally administered bit (second-least-significant bit of first octet) indicates random/virtual MAC."""
    norm = normalize_mac(mac)
    if not norm:
        return False
    first_octet = int(norm[:2], 16)
    return bool(first_octet & 0x02)


def is_multicast(mac: str | None) -> bool:
    norm = normalize_mac(mac)
    if not norm:
        return False
    return bool(int(norm[:2], 16) & 0x01)


def parse_oui_text(text: str) -> dict[str, str]:
    """Parse IEEE oui.txt (`AA-BB-CC   (hex)\t\tVendor`) or Wireshark `manuf` (`AA:BB:CC\tVendor`)."""
    db: dict[str, str] = {}
    hex_line = re.compile(
        r"^([0-9A-Fa-f]{2}[-:]?[0-9A-Fa-f]{2}[-:]?[0-9A-Fa-f]{2})\s+(?:\(hex\)\s*|\(base 16\)\s*)?(.+)$"
    )
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        m = hex_line.match(line)
        if not m:
            continue
        prefix = m.group(1).upper().replace("-", ":")
        if len(prefix) == 6:
            prefix = ":".join(prefix[i : i + 2] for i in range(0, 6, 2))
        vendor = m.group(2).split("\t")[0].strip()
        if len(prefix) == 8 and vendor:
            db[prefix] = vendor
    return db
