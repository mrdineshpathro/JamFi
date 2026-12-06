"""Live 802.11 observer using Scapy: RSN/PMF beacon enrichment, client activity, and EAPOL tracking.

`LiveObserver.handle_packet()` is pure with respect to sockets and can be driven directly by
unit tests or pcap replays. `start()`/`stop()` run a bounded-timeout sniff loop in a daemon thread.
"""

from __future__ import annotations

import contextlib
import logging
import queue
import struct
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from jamfi.capture.models import AccessPoint, Band, Client, ScanSnapshot, normalize_mac
from jamfi.capture.oui import OUILookup, is_randomized
from jamfi.capture.rsn import iter_ies, parse_ies

log = logging.getLogger(__name__)

# WPA/RSN Key Information field bits (big-endian on wire)
KEY_INFO_INSTALL = 0x0040
KEY_INFO_ACK = 0x0080
KEY_INFO_MIC = 0x0100
KEY_INFO_SECURE = 0x0200

HANDSHAKE_WINDOW_S = 20.0


@dataclass
class WirelessEvent:
    kind: str  # ap_beacon | channel_change | client_seen | probe_request | disconnect | reassoc | eapol | handshake
    timestamp: float
    bssid: str | None = None
    client_mac: str | None = None
    channel: int | None = None
    detail: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "timestamp": self.timestamp,
            "bssid": self.bssid,
            "client_mac": self.client_mac,
            "channel": self.channel,
            "detail": self.detail,
        }


@dataclass
class HandshakeState:
    client_mac: str
    bssid: str
    messages: set[int] = field(default_factory=set)
    replay_counters: dict[int, int] = field(default_factory=dict)
    started_at: float = field(default_factory=time.monotonic)
    updated_at: float = field(default_factory=time.monotonic)
    complete: bool = False

    @property
    def label(self) -> str:
        return "+".join(f"M{m}" for m in sorted(self.messages)) or "none"


def _collect_ies(mgmt_payload: Any) -> tuple[bytes, str, int | None]:
    """Walk Dot11Elt chain AND any trailing Raw IE bytes (Scapy stops Dot11Elt guessing after DSSSet).

    Returns (raw_ie_bytes, essid, dsss_channel).
    """
    from scapy.compat import raw
    from scapy.layers.dot11 import Dot11Elt
    from scapy.packet import NoPayload, Padding, Raw

    ies = bytearray()
    essid = ""
    dss_channel: int | None = None
    elt = mgmt_payload
    while elt is not None and not isinstance(elt, NoPayload):
        if isinstance(elt, Dot11Elt):
            ies.extend(raw(elt))
            if elt.ID == 0 and elt.info:
                essid = elt.info.replace(b"\x00", b"").decode("utf-8", errors="replace")
            elif elt.ID == 3 and elt.info:
                dss_channel = elt.info[0]
        elif isinstance(elt, (Raw, Padding)):
            chunk = bytes(elt.load) if hasattr(elt, "load") else bytes(elt)
            ies.extend(chunk)
            for tag_id, val in iter_ies(chunk):
                if tag_id == 0 and val:
                    essid = val.replace(b"\x00", b"").decode("utf-8", errors="replace")
                elif tag_id == 3 and val:
                    dss_channel = val[0]
        elt = elt.payload
    return bytes(ies), essid, dss_channel


def classify_eapol_key_info(key_info: int) -> int | None:
    """Return 4-way handshake message number (1..4) from WPA/RSN Key Information bits."""
    ack = bool(key_info & KEY_INFO_ACK)
    mic = bool(key_info & KEY_INFO_MIC)
    secure = bool(key_info & KEY_INFO_SECURE)
    if ack and not mic:
        return 1
    if not ack and mic and not secure:
        return 2
    if ack and mic:
        return 3
    if not ack and mic and secure:
        return 4
    return None


def parse_eapol_key_descriptor(payload: bytes) -> tuple[int, int] | None:
    """Parse raw EAPOL-Key descriptor body -> (message_number, replay_counter), or None if group/invalid."""
    if len(payload) < 13:
        return None
    desc_type = payload[0]
    if desc_type not in {1, 2, 254}:  # RC4 / RSN / WPA descriptors
        return None
    (key_info,) = struct.unpack_from("!H", payload, 1)
    if not (key_info & 0x0008):  # Key Type must be Pairwise (1) for 4-way handshake
        return None
    msg = classify_eapol_key_info(key_info)
    if msg is None:
        return None
    (replay,) = struct.unpack_from("!Q", payload, 5)
    return msg, replay


class LiveObserver:
    def __init__(
        self,
        interface: str,
        *,
        oui: OUILookup | None = None,
        pcap_path: str | Path | None = None,
        pcap_scope_bssids: set[str] | None = None,
    ) -> None:
        self.interface = interface
        self.oui = oui or OUILookup()
        self.pcap_path = Path(pcap_path) if pcap_path else None
        self.pcap_scope_bssids = {b.upper() for b in pcap_scope_bssids} if pcap_scope_bssids else None
        self.events: queue.Queue[WirelessEvent] = queue.Queue(maxsize=5000)
        self.handshakes: dict[tuple[str, str], HandshakeState] = {}
        self.ap_channels: dict[str, int] = {}
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._pcap_writer: Any = None
        self._lock = threading.Lock()
        self.packets_seen = 0
        self.error: str | None = None

    def _emit(self, event: WirelessEvent) -> None:
        with contextlib.suppress(queue.Full):
            self.events.put_nowait(event)

    def _track_handshake(self, client_mac: str, bssid: str, msg: int, replay: int, ts: float) -> None:
        with self._lock:
            key = (client_mac, bssid)
            state = self.handshakes.get(key)
            if state is None or (msg == 1 and (state.complete or ts - state.updated_at > HANDSHAKE_WINDOW_S)):
                state = HandshakeState(client_mac=client_mac, bssid=bssid, started_at=ts)
                self.handshakes[key] = state
            state.messages.add(msg)
            state.replay_counters[msg] = replay
            state.updated_at = ts
            if not state.complete and ({1, 2} <= state.messages or {2, 3} <= state.messages):
                state.complete = True
                self._emit(
                    WirelessEvent(
                        "handshake",
                        ts,
                        bssid=bssid,
                        client_mac=client_mac,
                        detail={"messages": state.label, "complete": True},
                    )
                )

    def handle_packet(self, pkt: Any, ts: float | None = None) -> None:
        from scapy.compat import raw
        from scapy.layers.dot11 import (
            Dot11,
            Dot11AssoReq,
            Dot11Beacon,
            Dot11Deauth,
            Dot11Disas,
            Dot11ProbeReq,
            Dot11ProbeResp,
            Dot11ReassoReq,
            RadioTap,
        )
        from scapy.layers.eap import EAPOL

        ts = float(getattr(pkt, "time", None) or time.time()) if ts is None else ts
        if not pkt.haslayer(Dot11):
            return
        dot11: Any = pkt[Dot11]
        self.packets_seen += 1

        bssid = normalize_mac(dot11.addr3)
        in_scope = self.pcap_scope_bssids is None or (bssid is not None and bssid in self.pcap_scope_bssids)
        if self._pcap_writer is not None and in_scope:
            try:
                self._pcap_writer.write(pkt)
            except Exception:  # noqa: BLE001
                log.debug("pcap write failed", exc_info=True)

        rt = pkt[RadioTap] if pkt.haslayer(RadioTap) else None
        power = getattr(rt, "dBm_AntSignal", None) if rt is not None else None
        if power is not None:
            power = int(power)
        freq = getattr(rt, "ChannelFrequency", None) if rt is not None else None

        # --- Management: Beacon / Probe Response (AP capabilities + PMF) ---
        if pkt.haslayer(Dot11Beacon) or pkt.haslayer(Dot11ProbeResp):
            mgmt = pkt[Dot11Beacon] if pkt.haslayer(Dot11Beacon) else pkt[Dot11ProbeResp]
            ap_mac = normalize_mac(dot11.addr3) or normalize_mac(dot11.addr2)
            if not ap_mac:
                return
            privacy = bool(int(mgmt.cap) & 0x0010)
            ie_bytes, essid, dss_channel = _collect_ies(mgmt.payload)
            channel = dss_channel
            if channel is None and freq:
                band_f = Band.from_frequency(int(freq))
                channel = int(round((int(freq) - 2407) / 5)) if band_f == Band.GHZ_2_4 else None
            sec = parse_ies(ie_bytes, privacy_bit=privacy)
            prev_ch = self.ap_channels.get(ap_mac)
            if prev_ch is not None and channel is not None and channel != prev_ch:
                self._emit(
                    WirelessEvent(
                        "channel_change",
                        ts,
                        bssid=ap_mac,
                        channel=channel,
                        detail={"previous_channel": prev_ch, "essid": essid},
                    )
                )
            if channel is not None:
                self.ap_channels[ap_mac] = channel
            self._emit(
                WirelessEvent(
                    "ap_beacon",
                    ts,
                    bssid=ap_mac,
                    channel=channel,
                    detail={
                        "essid": essid,
                        "power_dbm": power,
                        "freq_mhz": int(freq) if freq else None,
                        "security": sec.to_dict(),
                    },
                )
            )
            return

        # --- Management: Deauth / Disassoc observed on air ---
        if pkt.haslayer(Dot11Deauth) or pkt.haslayer(Dot11Disas):
            layer = pkt[Dot11Deauth] if pkt.haslayer(Dot11Deauth) else pkt[Dot11Disas]
            ap_mac = bssid or normalize_mac(dot11.addr1) or normalize_mac(dot11.addr2)
            # If AP -> client: addr2 is AP, addr1 is victim; if client -> AP: addr2 is client
            src = normalize_mac(dot11.addr2)
            dst = normalize_mac(dot11.addr1)
            client = dst if src == ap_mac else src
            self._emit(
                WirelessEvent(
                    "disconnect",
                    ts,
                    bssid=ap_mac,
                    client_mac=client,
                    detail={
                        "frame": "deauth" if pkt.haslayer(Dot11Deauth) else "disassoc",
                        "reason": int(getattr(layer, "reason", 0)),
                        "broadcast": dst is None,
                    },
                )
            )
            return

        # --- Management: Association / Reassociation ---
        if pkt.haslayer(Dot11ReassoReq) or pkt.haslayer(Dot11AssoReq):
            is_reasso = pkt.haslayer(Dot11ReassoReq)
            mgmt = pkt[Dot11ReassoReq] if is_reasso else pkt[Dot11AssoReq]
            client = normalize_mac(dot11.addr2)
            ap_mac = normalize_mac(dot11.addr1) or bssid
            ie_bytes, _, _ = _collect_ies(mgmt.payload)
            cli_sec = parse_ies(ie_bytes, privacy_bit=True)
            client_pmf = (
                True if cli_sec.pmf.value in {"required", "capable"} else (False if cli_sec.authoritative_pmf else None)
            )
            if client and ap_mac:
                self._emit(
                    WirelessEvent(
                        "reassoc" if is_reasso else "assoc",
                        ts,
                        bssid=ap_mac,
                        client_mac=client,
                        detail={"power_dbm": power, "client_pmf": client_pmf},
                    )
                )
            return

        # --- Management: Probe Request ---
        if pkt.haslayer(Dot11ProbeReq):
            client = normalize_mac(dot11.addr2)
            _, essid, _ = _collect_ies(pkt[Dot11ProbeReq].payload)
            if client:
                self._emit(
                    WirelessEvent("probe_request", ts, client_mac=client, detail={"essid": essid, "power_dbm": power})
                )
            return

        # --- EAPOL 4-way handshake ---
        if pkt.haslayer(EAPOL):
            eapol = pkt[EAPOL]
            if int(getattr(eapol, "type", 0)) == 3:  # EAPOL-Key
                parsed = parse_eapol_key_descriptor(raw(eapol.payload))
                if parsed and bssid:
                    msg, replay = parsed
                    src = normalize_mac(dot11.addr2)
                    dst = normalize_mac(dot11.addr1)
                    client = dst if src == bssid else src
                    if client:
                        self._track_handshake(client, bssid, msg, replay, ts)
                        self._emit(
                            WirelessEvent(
                                "eapol",
                                ts,
                                bssid=bssid,
                                client_mac=client,
                                detail={"message": msg, "replay": replay},
                            )
                        )
            return

        # --- Data frames: client <-> AP association inference ---
        if int(dot11.type) == 2:
            fc = int(dot11.FCfield)
            to_ds = bool(fc & 0x01)
            from_ds = bool(fc & 0x02)
            if to_ds and not from_ds:
                client, ap_mac = normalize_mac(dot11.addr2), normalize_mac(dot11.addr1)
            elif from_ds and not to_ds:
                client, ap_mac = normalize_mac(dot11.addr1), normalize_mac(dot11.addr2)
            else:
                client, ap_mac = None, bssid
            if client:
                self._emit(WirelessEvent("data", ts, bssid=ap_mac, client_mac=client, detail={"power_dbm": power}))

    def apply_to_snapshot(self, snapshot: ScanSnapshot, max_events: int = 2000) -> int:
        """Drain queued events into a ScanSnapshot (used during live recon). Returns events applied."""
        applied = 0
        while applied < max_events:
            try:
                ev = self.events.get_nowait()
            except queue.Empty:
                break
            applied += 1
            if ev.kind == "ap_beacon" and ev.bssid:
                ap = snapshot.aps.get(ev.bssid)
                if ap is None:
                    ap = AccessPoint(bssid=ev.bssid, vendor=self.oui.lookup(ev.bssid))
                    snapshot.aps[ev.bssid] = ap
                essid = ev.detail.get("essid") or ""
                if essid:
                    ap.essid, ap.hidden = essid, False
                if ev.channel:
                    ap.channel = ev.channel
                    ap.band = Band.from_channel(ev.channel)
                freq = ev.detail.get("freq_mhz")
                if freq:
                    ap.band = Band.from_frequency(int(freq))
                if ev.detail.get("power_dbm") is not None:
                    ap.power_dbm = ev.detail["power_dbm"]
                    ap.record_signal()
                ap.beacons += 1
                sec_data = ev.detail.get("security")
                if sec_data and sec_data.get("authoritative_pmf"):
                    from jamfi.capture.models import SecurityProfile

                    ap.security = SecurityProfile.from_dict(sec_data)
                ap.last_seen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev.timestamp))
            elif ev.kind in {"data", "assoc", "reassoc", "probe_request"} and ev.client_mac:
                cli = snapshot.clients.get(ev.client_mac)
                if cli is None:
                    cli = Client(
                        mac=ev.client_mac,
                        vendor=self.oui.lookup(ev.client_mac),
                        randomized_mac=is_randomized(ev.client_mac),
                        first_seen=time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev.timestamp)),
                    )
                    snapshot.clients[ev.client_mac] = cli
                if ev.bssid:
                    cli.bssid = ev.bssid
                probed = ev.detail.get("essid") if ev.kind == "probe_request" else None
                if probed and probed not in cli.probed_essids:
                    cli.probed_essids.append(probed)
                if ev.detail.get("power_dbm") is not None:
                    cli.power_dbm = ev.detail["power_dbm"]
                if ev.detail.get("client_pmf") is not None:
                    cli.pmf_capable = ev.detail["client_pmf"]
                cli.packets += 1
                cli.last_seen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ev.timestamp))
        if applied:
            snapshot.link_clients()
        return applied

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        if self.pcap_path is not None:
            from scapy.utils import PcapWriter

            self.pcap_path.parent.mkdir(parents=True, exist_ok=True)
            self._pcap_writer = PcapWriter(str(self.pcap_path), append=False, sync=True)
        self._stop.clear()
        self._thread = threading.Thread(target=self._run, name=f"jamfi-sniff-{self.interface}", daemon=True)
        self._thread.start()

    def _run(self) -> None:
        from scapy.sendrecv import sniff

        while not self._stop.is_set():
            try:
                sniff(
                    iface=self.interface,
                    prn=self.handle_packet,
                    store=False,
                    timeout=0.5,
                    stop_filter=lambda _: self._stop.is_set(),
                )
            except Exception as exc:  # noqa: BLE001
                self.error = str(exc)
                log.error("Live sniffer error on %s: %s", self.interface, exc)
                break

    def stop(self) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
        if self._pcap_writer is not None:
            try:
                self._pcap_writer.close()
            finally:
                self._pcap_writer = None
