"""Hardware-free scanner & radio simulator for `--mock` mode, demos, and CI.

The simulator models real 802.11w semantics:
  - WPA3 / PMF-Required BSSIDs ignore unauthenticated deauth (verdict: Protected).
  - WPA2 with PMF Capable protects PMF-negotiating clients but leaves legacy clients exposed
    (verdict: Partially Protected, with reconnect latency + 4-way handshake on legacy client).
  - WPA2/WPA3 transition with a non-PMF IoT client exposes that client (verdict: Vulnerable).
"""

from __future__ import annotations

import copy
import heapq
import random
import time
from pathlib import Path

from jamfi.capture.airodump import enrich_from_netxml, load_scan_files, parse_airodump_csv
from jamfi.capture.models import Band, ScanSnapshot
from jamfi.capture.oui import OUILookup
from jamfi.capture.sniffer import WirelessEvent

EMBEDDED_CSV = """BSSID, First time seen, Last time seen, channel, Speed, Privacy, Cipher, Authentication, Power, # beacons, # IV, LAN IP, ID-length, ESSID, Key
 70:A7:41:12:34:56, 2026-12-06 10:00:00, 2026-12-06 10:00:15,  6, 130, WPA2, CCMP, PSK, -42, 150, 1840, 192.168.  1.  1, 11, HomeLab-2G,
 70:A7:41:12:34:57, 2026-12-06 10:00:00, 2026-12-06 10:00:15, 36, 540, WPA3, CCMP, SAE, -48, 140, 920,   0.  0.  0.  0, 11, HomeLab-5G,
 5C:62:8B:AA:BB:CC, 2026-12-06 10:00:00, 2026-12-06 10:00:15, 11, 270, WPA2 WPA3, CCMP, PSK SAE, -51, 132, 3100,   0.  0.  0.  0, 16, Office, Floor 2
 24:5A:4C:00:11:22, 2026-12-06 10:00:00, 2026-12-06 10:00:15,  1,  54, WPA2, TKIP CCMP, PSK, -60, 98, 12,   0.  0.  0.  0,  9, <length:  9>,
 A0:BD:CD:44:55:66, 2026-12-06 10:00:00, 2026-12-06 10:00:15, 44, 130, OPN, , , -78, 88, 45,   0.  0.  0.  0, 10, Cafe_Guest,
 B8:27:EB:01:02:03, 2026-12-06 10:00:00, 2026-12-06 10:00:15,  3,  11, WEP, WEP, OPN, -81, 60, 4,   0.  0.  0.  0, 10, OldPrinter,
 24:DE:C6:77:88:99, 2026-12-06 10:00:00, 2026-12-06 10:00:15,149, 866, OWE, CCMP, OWE, -66, 77, 210,   0.  0.  0.  0, 12, EnhancedOpen,
 02:11:22:33:44:55, 2026-12-06 10:00:00, 2026-12-06 10:00:15, -1,  -1, WPA2, CCMP, PSK, -1,  2,  0,   0.  0.  0.  0,  0, ,
 9C:99:A0:66:77:88, 2026-12-06 10:00:00, 2026-12-06 10:00:15, 37, 1200, WPA3, GCMP, SAE, -53, 64, 120,   0.  0.  0.  0, 10, HomeLab-6E,

Station MAC, First time seen, Last time seen, Power, # packets, BSSID, Probed ESSIDs
 F0:18:98:10:20:30, 2026-12-06 10:00:02, 2026-12-06 10:00:15, -39,  512, 70:A7:41:12:34:56, HomeLab-2G
 DA:A1:19:AA:BB:01, 2026-12-06 10:00:03, 2026-12-06 10:00:15, -45,  128, 70:A7:41:12:34:56,
 24:0A:C4:99:88:77, 2026-12-06 10:00:01, 2026-12-06 10:00:15, -55, 2300, 5C:62:8B:AA:BB:CC, Office, Floor 2
 8C:F5:A3:11:22:33, 2026-12-06 10:00:05, 2026-12-06 10:00:15, -62,   42, (not associated), HomeLab-5G,Cafe_Guest
 70:A7:41:99:99:99, 2026-12-06 10:00:04, 2026-12-06 10:00:15, -50,   90, A0:BD:CD:44:55:66,
"""

EMBEDDED_NETXML = """<?xml version="1.0" encoding="utf-8"?>
<detection-run kismet-version="mock">
  <wireless-network number="1" type="infrastructure">
    <SSID><encryption>WPA2+PSK</encryption><encryption>AES-CCM</encryption><encryption>MFP-capable</encryption><essid cloaked="false">HomeLab-2G</essid></SSID>
    <BSSID>70:A7:41:12:34:56</BSSID><manuf>Ubiquiti Inc</manuf><channel>6</channel><freqmhz>2437 1990</freqmhz>
  </wireless-network>
  <wireless-network number="2" type="infrastructure">
    <SSID><encryption>WPA3+SAE</encryption><encryption>AES-CCM</encryption><encryption>MFP-required</encryption><essid cloaked="false">HomeLab-5G</essid></SSID>
    <BSSID>70:A7:41:12:34:57</BSSID><manuf>Ubiquiti Inc</manuf><channel>36</channel><freqmhz>5180 1060</freqmhz>
  </wireless-network>
  <wireless-network number="3" type="infrastructure">
    <SSID><encryption>WPA2+PSK</encryption><encryption>WPA3+SAE</encryption><encryption>WPS</encryption><encryption>AES-CCM</encryption><essid cloaked="false">Office, Floor 2</essid></SSID>
    <BSSID>5C:62:8B:AA:BB:CC</BSSID><manuf>TP-Link</manuf><channel>11</channel><freqmhz>2462 3232</freqmhz>
  </wireless-network>
  <wireless-network number="9" type="infrastructure">
    <SSID><encryption>WPA3+SAE</encryption><encryption>GCMP</encryption><encryption>MFP-required</encryption><essid cloaked="false">HomeLab-6E</essid></SSID>
    <BSSID>9C:99:A0:66:77:88</BSSID><manuf>Xiaomi</manuf><channel>37</channel><freqmhz>6135 184</freqmhz>
  </wireless-network>
</detection-run>
"""


def default_fixture_path() -> Path | None:
    candidate = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "scan_mixed-01.csv"
    return candidate if candidate.is_file() else None


class MockScanner:
    def __init__(self, fixture: str | Path | None = None, *, oui: OUILookup | None = None, seed: int = 42) -> None:
        self.oui = oui or OUILookup()
        self.rng = random.Random(seed)
        if fixture:
            self.base = load_scan_files(fixture, interface="mock0mon", oui=self.oui)
        else:
            fx = default_fixture_path()
            if fx is not None:
                self.base = load_scan_files(fx, interface="mock0mon", oui=self.oui)
            else:
                self.base = enrich_from_netxml(
                    parse_airodump_csv(EMBEDDED_CSV, interface="mock0mon", oui=self.oui),
                    EMBEDDED_NETXML,
                    oui=self.oui,
                )
        self.base.mock = True

    def scan(
        self, interface: str = "mock0mon", band: str = "all", previous: ScanSnapshot | None = None
    ) -> ScanSnapshot:
        snap = copy.deepcopy(self.base)
        snap.interface = interface
        snap.mock = True
        for ap in snap.aps.values():
            base_power = self.base.aps[ap.bssid].power_dbm
            ap.power_dbm = None if base_power is None else max(-95, min(-20, base_power + self.rng.randint(-3, 3)))
            ap.beacons += self.rng.randint(2, 12)
            ap.data_packets += self.rng.randint(0, 180)
            ap.signal_history = []
            ap.record_signal()
        for cli in snap.clients.values():
            cli.packets += self.rng.randint(0, 60)
            if cli.power_dbm is not None:
                cli.power_dbm = max(-95, min(-20, cli.power_dbm + self.rng.randint(-2, 2)))
        snap.link_clients()

        key = band.lower()
        if key in {"2.4", "5", "6"}:
            wanted = {"2.4": Band.GHZ_2_4, "5": Band.GHZ_5, "6": Band.GHZ_6}[key]
            snap.aps = {b: a for b, a in snap.aps.items() if a.band == wanted}
            snap.link_clients()
        if previous is not None:
            return previous.merge(snap)
        return snap


class MockRadioSimulator:
    """Deterministic event generator responding to bursts on allowlisted mock targets."""

    def __init__(self, *, seed: int = 7) -> None:
        self.rng = random.Random(seed)
        self._pending: list[tuple[float, int, WirelessEvent]] = []
        self._seq = 0
        self._next_ambient = 0.0
        self._cooldowns: dict[tuple[str, str], float] = {}

    def _schedule(self, delay: float, event: WirelessEvent, now: float) -> None:
        self._seq += 1
        event.timestamp = now + delay
        heapq.heappush(self._pending, (event.timestamp, self._seq, event))

    def on_burst(
        self, bssid: str, client_mac: str | None, *, frame_type: str = "deauth", now: float | None = None
    ) -> None:
        now = time.monotonic() if now is None else now
        # (vulnerable_client, reconnect_delay, exposed_handshake)
        behaviors: dict[str, tuple[str | None, float, bool]] = {
            # WPA2 PMF Capable: legacy Apple client lacks PMF; randomized client negotiates PMF and stays up
            "70:A7:41:12:34:56": ("F0:18:98:10:20:30", 1.10, True),
            # WPA2/WPA3 transition: Espressif IoT client has no PMF
            "5C:62:8B:AA:BB:CC": ("24:0A:C4:99:88:77", 1.45, True),
        }
        if bssid not in behaviors:
            return  # WPA3 / PMF-Required / Open / no vulnerable client
        victim, reconnect_delay, handshake = behaviors[bssid]
        if victim is None:
            return
        if client_mac is not None and client_mac != victim:
            return  # targeting a PMF-negotiating client directly -> ignored

        cd_key = (bssid, victim)
        if now < self._cooldowns.get(cd_key, 0.0):
            return
        self._cooldowns[cd_key] = now + reconnect_delay + 0.6

        self._schedule(
            0.08,
            WirelessEvent("disconnect", now, bssid=bssid, client_mac=victim, detail={"frame": frame_type, "reason": 7}),
            now,
        )
        self._schedule(
            reconnect_delay,
            WirelessEvent("reassoc", now, bssid=bssid, client_mac=victim, detail={"client_pmf": False}),
            now,
        )
        if handshake:
            for idx, msg in enumerate((1, 2, 3, 4)):
                self._schedule(
                    reconnect_delay + 0.04 * (idx + 1),
                    WirelessEvent(
                        "eapol", now, bssid=bssid, client_mac=victim, detail={"message": msg, "replay": idx + 1}
                    ),
                    now,
                )
            self._schedule(
                reconnect_delay + 0.20,
                WirelessEvent(
                    "handshake",
                    now,
                    bssid=bssid,
                    client_mac=victim,
                    detail={"messages": "M1+M2+M3+M4", "complete": True},
                ),
                now,
            )

    def poll(self, now: float | None = None) -> list[WirelessEvent]:
        now = time.monotonic() if now is None else now
        ready: list[WirelessEvent] = []
        while self._pending and self._pending[0][0] <= now:
            _, _, ev = heapq.heappop(self._pending)
            ev.timestamp = time.time()  # wall-clock for UI/logs
            ready.append(ev)
        return ready
