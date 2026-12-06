"""Multi-band airodump-ng runner and robust CSV / Kismet netxml parser."""

from __future__ import annotations

import csv
import io
import logging
import tempfile
import xml.etree.ElementTree as ET
from collections.abc import Iterable
from pathlib import Path
from threading import Event

from jamfi.capture.models import (
    AccessPoint,
    Band,
    Client,
    PMFMode,
    ScanSnapshot,
    SecurityType,
    normalize_mac,
)
from jamfi.capture.oui import OUILookup, is_randomized
from jamfi.capture.rsn import AKM_NAMES, CIPHER_NAMES, WPA3_AKMS, profile_from_privacy
from jamfi.system.process import interruptible_sleep, popen_group, terminate_group

log = logging.getLogger(__name__)


def _to_int(value: str | None) -> int | None:
    if value is None:
        return None
    cleaned = value.strip()
    if not cleaned or cleaned == "-1":
        return None
    try:
        return int(float(cleaned))
    except ValueError:
        return None


def _clean_essid(raw: str) -> tuple[str, bool]:
    """Return (essid, hidden). Handles airodump hidden placeholders and NUL padding."""
    text = raw.replace("\x00", "").strip()
    if len(text) >= 2 and text.startswith('"') and text.endswith('"'):
        text = text[1:-1].strip()
    if text.lower().startswith("<length:"):
        return "", True
    if text.startswith("\x00") or not text:
        return "", False
    return text, False


def resolve_band_arg(band: str | Iterable[Band]) -> str:
    """Map user band selection to airodump-ng --band value (bg / a / abg)."""
    if isinstance(band, str):
        key = band.strip().lower()
        if key in {"2.4", "2.4ghz", "2g", "g", "bg"}:
            return "bg"
        if key in {"5", "5ghz", "a"}:
            return "a"
        return "abg"
    bands = set(band)
    has_24 = Band.GHZ_2_4 in bands
    has_high = bool(bands & {Band.GHZ_5, Band.GHZ_6})
    if has_24 and has_high:
        return "abg"
    if has_high:
        return "a"
    return "bg"


def parse_airodump_csv(
    text: str,
    *,
    interface: str = "",
    oui: OUILookup | None = None,
) -> ScanSnapshot:
    """Parse airodump-ng CSV output into APs AND stations.

    Fixes JamFi v1.0 bugs:
      - AP block is BEFORE the first blank line; station block is AFTER it.
      - Uses csv.reader AND joins trailing ESSID columns so commas in ESSIDs never shift fields.
      - Keeps hidden SSIDs, encryption/cipher/auth, and station->BSSID associations.
    """
    oui = oui or OUILookup()
    snap = ScanSnapshot(interface=interface)
    section: str | None = None
    reader = csv.reader(io.StringIO(text), skipinitialspace=False)

    for row in reader:
        cells = [c.strip() for c in row]
        if not any(cells):
            continue
        first = cells[0].lstrip("\ufeff").strip()
        if first == "BSSID":
            section = "ap"
            continue
        if first == "Station MAC":
            section = "station"
            continue
        # Fallback for exports without headers: detect by column count + MAC in col 0
        if section is None:
            if len(cells) >= 14 and normalize_mac(cells[0]):
                section = "ap"
            else:
                continue

        if section == "ap":
            bssid = normalize_mac(cells[0])
            if not bssid or len(cells) < 14:
                continue
            channel = _to_int(cells[3])
            speed = _to_int(cells[4])
            privacy = cells[5]
            cipher = cells[6]
            auth = cells[7]
            power = _to_int(cells[8])
            beacons = _to_int(cells[9]) or 0
            data_pkts = _to_int(cells[10]) or 0
            # ESSID is col 13; col 14 is airodump's (usually empty) Key column.
            # Drop a single trailing empty Key column, then rejoin if unquoted commas split the ESSID.
            essid_cols = row[13:]
            if len(essid_cols) > 1 and essid_cols[-1].strip() == "":
                essid_cols = essid_cols[:-1]
            essid, hidden = _clean_essid(",".join(essid_cols))
            sec = profile_from_privacy(privacy, cipher, auth)
            ap = AccessPoint(
                bssid=bssid,
                essid=essid,
                hidden=hidden,
                channel=channel,
                band=Band.from_channel(channel),
                power_dbm=power,
                beacons=beacons,
                data_packets=data_pkts,
                speed_mbps=speed,
                security=sec,
                vendor=oui.lookup(bssid),
                first_seen=cells[1] if len(cells) > 1 else "",
                last_seen=cells[2] if len(cells) > 2 else "",
            )
            ap.record_signal()
            if bssid in snap.aps:
                old = snap.aps[bssid]
                ap.beacons = max(ap.beacons, old.beacons)
                ap.data_packets = max(ap.data_packets, old.data_packets)
                if not ap.essid and old.essid:
                    ap.essid, ap.hidden = old.essid, old.hidden
            snap.aps[bssid] = ap

        elif section == "station":
            mac = normalize_mac(cells[0])
            if not mac or len(cells) < 6:
                continue
            power = _to_int(cells[3])
            packets = _to_int(cells[4]) or 0
            bssid = normalize_mac(cells[5])
            probed_raw = ",".join(row[6:]) if len(row) > 6 else ""
            probed = [p.replace("\x00", "").strip() for p in probed_raw.split(",") if p.strip()]
            client = Client(
                mac=mac,
                bssid=bssid,
                power_dbm=power,
                packets=packets,
                probed_essids=probed,
                vendor=oui.lookup(mac),
                randomized_mac=is_randomized(mac),
                first_seen=cells[1] if len(cells) > 1 else "",
                last_seen=cells[2] if len(cells) > 2 else "",
            )
            if mac in snap.clients:
                old_cli = snap.clients[mac]
                client.packets = max(client.packets, old_cli.packets)
                client.probed_essids = list(dict.fromkeys(old_cli.probed_essids + client.probed_essids))
                if client.bssid is None:
                    client.bssid = old_cli.bssid
            snap.clients[mac] = client

    snap.link_clients()
    return snap


def _classify_netxml_encryption(encs: list[str]) -> tuple[SecurityType, list[str], list[str], PMFMode, bool]:
    """Interpret Kismet/airodump netxml <encryption> tokens (e.g. WPA2+AES-CCM, WPA3+SAE, WEP, None, WPS)."""
    joined = " ".join(encs).upper()
    ciphers: list[str] = []
    akms: list[str] = []
    wps = "WPS" in joined
    if any(tok in joined for tok in ("TKIP",)):
        ciphers.append("TKIP")
    if any(tok in joined for tok in ("CCMP", "AES-CCM", "AES")):
        ciphers.append("CCMP")
    if "GCMP" in joined:
        ciphers.append("GCMP")
    if "WEP" in joined:
        ciphers.append("WEP")

    for _code, name in AKM_NAMES.items():
        if name in joined and name not in akms:
            akms.append(name)
    if "PSK" in joined and "PSK" not in akms:
        akms.append("PSK")
    if ("MGT" in joined or "EAP" in joined or "802.1X" in joined) and "802.1X" not in akms:
        akms.append("802.1X")

    pmf = PMFMode.UNKNOWN
    authoritative = False
    if "MFP-REQUIRED" in joined or "PMF-REQUIRED" in joined:
        pmf, authoritative = PMFMode.REQUIRED, True
    elif "MFP-CAPABLE" in joined or "PMF-CAPABLE" in joined:
        pmf, authoritative = PMFMode.CAPABLE, True

    if "OWE" in joined:
        sec = SecurityType.OWE
    elif "WPA3" in joined or bool(set(akms) & WPA3_AKMS):
        sec = SecurityType.WPA2_WPA3 if ("WPA2" in joined or "PSK" in akms or "802.1X" in akms) else SecurityType.WPA3
    elif "WPA2" in joined or "RSN" in joined:
        sec = SecurityType.WPA2
    elif "WPA" in joined or "WPA1" in joined:
        sec = SecurityType.WPA
    elif "WEP" in joined:
        sec = SecurityType.WEP
    elif joined in {"", "NONE", "OPN", "OPEN"}:
        sec = SecurityType.OPEN
    else:
        sec = SecurityType.UNKNOWN

    if not authoritative:
        if sec in {SecurityType.WPA3, SecurityType.OWE}:
            pmf = PMFMode.REQUIRED
        elif sec in {SecurityType.OPEN, SecurityType.WEP, SecurityType.WPA}:
            pmf = PMFMode.DISABLED

    ciphers = [CIPHER_NAMES.get(4, "CCMP") if c == "CCM" else c for c in dict.fromkeys(ciphers)]
    return sec, ciphers, akms, pmf, wps


def enrich_from_netxml(snap: ScanSnapshot, netxml_text: str, oui: OUILookup | None = None) -> ScanSnapshot:
    """Enrich AP band (via <freqmhz>, disambiguates 5 vs 6 GHz) and encryption from Kismet netxml."""
    oui = oui or OUILookup()
    try:
        root = ET.fromstring(netxml_text)
    except ET.ParseError as exc:
        log.warning("Could not parse netxml: %s", exc)
        return snap

    for net in root.iter("wireless-network"):
        if net.get("type") not in {None, "infrastructure", "ap", "probe"}:
            continue
        bssid = normalize_mac(net.findtext("BSSID"))
        if not bssid:
            continue
        ap = snap.aps.get(bssid)
        if ap is None:
            ap = AccessPoint(bssid=bssid)
            snap.aps[bssid] = ap

        manuf = net.findtext("manuf")
        if manuf and manuf.strip():
            ap.vendor = manuf.strip()
        elif not ap.vendor:
            ap.vendor = oui.lookup(bssid)

        freq_txt = net.findtext("freqmhz")
        if freq_txt:
            freq = _to_int(freq_txt.split()[0])
            if freq:
                ap.band = Band.from_frequency(freq)
        ch = _to_int(net.findtext("channel"))
        if ch is not None:
            ap.channel = ch
            if ap.band == Band.UNKNOWN:
                ap.band = Band.from_channel(ch)

        ssid_node = net.find("SSID")
        if ssid_node is not None:
            essid_node = ssid_node.find("essid")
            if essid_node is not None and essid_node.text:
                cloaked = essid_node.get("cloaked", "false").lower() == "true"
                if not cloaked and essid_node.text.strip():
                    ap.essid = essid_node.text.replace("\x00", "").strip()
                    ap.hidden = False
            encs = [e.text.strip() for e in ssid_node.findall("encryption") if e.text and e.text.strip()]
            if encs:
                sec, ciphers, akms, pmf, wps = _classify_netxml_encryption(encs)
                if not ap.security.authoritative_pmf:
                    ap.security.security = sec if sec != SecurityType.UNKNOWN else ap.security.security
                    ap.security.ciphers = list(dict.fromkeys(ap.security.ciphers + ciphers))
                    ap.security.akms = list(dict.fromkeys(ap.security.akms + akms))
                    ap.security.wps = ap.security.wps or wps
                    if pmf != PMFMode.UNKNOWN or ap.security.pmf == PMFMode.UNKNOWN:
                        ap.security.pmf = pmf
                    if any("MFP-" in e.upper() or "PMF-" in e.upper() for e in encs):
                        ap.security.authoritative_pmf = True

    snap.link_clients()
    return snap


def load_scan_files(csv_path: str | Path, *, interface: str = "", oui: OUILookup | None = None) -> ScanSnapshot:
    """Load an airodump CSV (plus sibling .kismet.netxml if present) from disk."""
    oui = oui or OUILookup()
    p = Path(csv_path)
    snap = parse_airodump_csv(p.read_text(encoding="utf-8", errors="ignore"), interface=interface, oui=oui)
    # airodump emits foo-01.csv alongside foo-01.kismet.netxml
    stem = p.name[: -len(".csv")] if p.name.endswith(".csv") else p.name
    netxml_path = p.with_name(f"{stem}.kismet.netxml")
    if netxml_path.is_file():
        snap = enrich_from_netxml(snap, netxml_path.read_text(encoding="utf-8", errors="ignore"), oui=oui)
    return snap


class AirodumpRunner:
    """Runs airodump-ng in an isolated temp directory and parses whichever CSV it actually emits."""

    def __init__(self, oui: OUILookup | None = None) -> None:
        self.oui = oui or OUILookup()

    def build_command(self, mon_iface: str, prefix: Path, band: str = "all", channels: str | None = None) -> list[str]:
        cmd = [
            "airodump-ng",
            mon_iface,
            "--band",
            resolve_band_arg(band),
            "--write",
            str(prefix),
            "--write-interval",
            "1",
            "--output-format",
            "csv,netxml",
        ]
        if channels:
            cmd.extend(["--channel", channels])
        return cmd

    def scan(
        self,
        mon_iface: str,
        duration: float = 15.0,
        *,
        band: str = "all",
        channels: str | None = None,
        stop_event: Event | None = None,
    ) -> ScanSnapshot:
        with tempfile.TemporaryDirectory(prefix="jamfi-scan-") as tmp:
            prefix = Path(tmp) / "scan"
            cmd = self.build_command(mon_iface, prefix, band=band, channels=channels)
            log.info("Starting scan: %s", " ".join(cmd))
            proc = popen_group(cmd)
            try:
                interruptible_sleep(duration, stop_event)
            finally:
                terminate_group(proc, grace=2.0)

            csv_files = sorted(
                f for f in Path(tmp).glob("scan-*.csv") if not f.name.endswith((".kismet.csv", ".log.csv"))
            )
            if not csv_files:
                stderr_note = f" (airodump exit code {proc.returncode})"
                raise RuntimeError(f"airodump-ng produced no CSV output{stderr_note}")
            return load_scan_files(csv_files[0], interface=mon_iface, oui=self.oui)
