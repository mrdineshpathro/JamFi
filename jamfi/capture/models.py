"""Domain models for discovered access points, clients, and security capabilities."""

from __future__ import annotations

import re
from dataclasses import asdict, dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any

_MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}(:[0-9A-Fa-f]{2}){5}$")


def normalize_mac(mac: str | None) -> str | None:
    """Return canonical uppercase colon-separated MAC, or None if invalid/not-associated."""
    if not mac:
        return None
    cleaned = mac.strip().replace("-", ":").upper()
    if cleaned in {"(NOT ASSOCIATED)", "NOT ASSOCIATED", "00:00:00:00:00:00", "FF:FF:FF:FF:FF:FF"}:
        return None
    return cleaned if _MAC_RE.match(cleaned) else None


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class Band(str, Enum):
    GHZ_2_4 = "2.4"
    GHZ_5 = "5"
    GHZ_6 = "6"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {"2.4": "2.4 GHz", "5": "5 GHz", "6": "6 GHz", "unknown": "?"}[self.value]

    @classmethod
    def from_channel(cls, channel: int | None) -> Band:
        if channel is None or channel <= 0:
            return cls.UNKNOWN
        if 1 <= channel <= 14:
            return cls.GHZ_2_4
        if 32 <= channel <= 177:
            return cls.GHZ_5
        return cls.UNKNOWN

    @classmethod
    def from_frequency(cls, freq_mhz: int) -> Band:
        if 2400 <= freq_mhz <= 2500:
            return cls.GHZ_2_4
        if 4900 <= freq_mhz <= 5925:
            return cls.GHZ_5
        if 5925 < freq_mhz <= 7125:
            return cls.GHZ_6
        return cls.UNKNOWN


def channel_to_freq(channel: int | None, band: Band = Band.UNKNOWN) -> int | None:
    """Convert 802.11 channel number to center frequency in MHz."""
    if channel is None or channel <= 0:
        return None
    resolved = band if band != Band.UNKNOWN else Band.from_channel(channel)
    if resolved == Band.GHZ_2_4 and 1 <= channel <= 14:
        return 2484 if channel == 14 else 2407 + 5 * channel
    if resolved == Band.GHZ_5 and 1 <= channel <= 177:
        return 5000 + 5 * channel
    if resolved == Band.GHZ_6 and 1 <= channel <= 233:
        return 5935 if channel == 2 else 5950 + 5 * channel
    return None


class PMFMode(str, Enum):
    REQUIRED = "required"  # 802.11w MFPR=1 — unauthenticated deauth/disassoc ignored
    CAPABLE = "capable"  # MFPC=1, MFPR=0 — negotiated per client
    DISABLED = "disabled"  # No management frame protection
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {
            "required": "PMF Required",
            "capable": "PMF Capable",
            "disabled": "No PMF",
            "unknown": "PMF ?",
        }[self.value]


class SecurityType(str, Enum):
    OPEN = "OPEN"
    OWE = "OWE"
    WEP = "WEP"
    WPA = "WPA"
    WPA2 = "WPA2"
    WPA2_WPA3 = "WPA2/WPA3"
    WPA3 = "WPA3"
    UNKNOWN = "UNKNOWN"


@dataclass
class SecurityProfile:
    security: SecurityType = SecurityType.UNKNOWN
    ciphers: list[str] = field(default_factory=list)
    akms: list[str] = field(default_factory=list)
    pmf: PMFMode = PMFMode.UNKNOWN
    wps: bool = False
    raw_privacy: str = ""
    authoritative_pmf: bool = False  # True when parsed from actual RSN IE / netxml

    @property
    def is_open(self) -> bool:
        return self.security in {SecurityType.OPEN, SecurityType.OWE}

    @property
    def has_legacy(self) -> bool:
        legacy_ciphers = {"TKIP", "WEP", "WEP40", "WEP104"}
        return self.security in {SecurityType.WEP, SecurityType.WPA} or any(
            c.upper() in legacy_ciphers for c in self.ciphers
        )

    @property
    def deauth_effective_expected(self) -> bool | None:
        """Whether unauthenticated deauth is expected to work (False when PMF is required)."""
        if self.is_open or self.pmf == PMFMode.REQUIRED:
            return False
        if self.pmf in {PMFMode.DISABLED, PMFMode.CAPABLE}:
            return True
        if self.security == SecurityType.WPA3:
            return False
        if self.security in {SecurityType.WPA2, SecurityType.WPA, SecurityType.WEP}:
            return True
        return None

    def summary(self) -> str:
        parts = [self.security.value]
        if self.ciphers:
            parts.append("/".join(dict.fromkeys(self.ciphers)))
        if self.wps:
            parts.append("WPS")
        return " ".join(parts)

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["security"] = self.security.value
        data["pmf"] = self.pmf.value
        data["pmf_label"] = self.pmf.label
        data["deauth_effective_expected"] = self.deauth_effective_expected
        data["has_legacy"] = self.has_legacy
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> SecurityProfile:
        return cls(
            security=SecurityType(data.get("security", "UNKNOWN")),
            ciphers=list(data.get("ciphers", [])),
            akms=list(data.get("akms", [])),
            pmf=PMFMode(data.get("pmf", "unknown")),
            wps=bool(data.get("wps", False)),
            raw_privacy=data.get("raw_privacy", ""),
            authoritative_pmf=bool(data.get("authoritative_pmf", False)),
        )


@dataclass
class Client:
    mac: str
    bssid: str | None = None
    power_dbm: int | None = None
    packets: int = 0
    probed_essids: list[str] = field(default_factory=list)
    vendor: str | None = None
    randomized_mac: bool = False
    pmf_capable: bool | None = None
    first_seen: str = ""
    last_seen: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> Client:
        return cls(
            mac=normalize_mac(data["mac"]) or data["mac"],
            bssid=normalize_mac(data.get("bssid")),
            power_dbm=data.get("power_dbm"),
            packets=int(data.get("packets", 0)),
            probed_essids=list(data.get("probed_essids", [])),
            vendor=data.get("vendor"),
            randomized_mac=bool(data.get("randomized_mac", False)),
            pmf_capable=data.get("pmf_capable"),
            first_seen=data.get("first_seen", ""),
            last_seen=data.get("last_seen", ""),
        )


@dataclass
class AccessPoint:
    bssid: str
    essid: str = ""
    hidden: bool = False
    channel: int | None = None
    band: Band = Band.UNKNOWN
    power_dbm: int | None = None
    beacons: int = 0
    data_packets: int = 0
    speed_mbps: int | None = None
    security: SecurityProfile = field(default_factory=SecurityProfile)
    vendor: str | None = None
    client_macs: list[str] = field(default_factory=list)
    signal_history: list[int] = field(default_factory=list)
    first_seen: str = ""
    last_seen: str = ""

    @property
    def display_essid(self) -> str:
        if self.essid:
            return self.essid
        return "<hidden>" if self.hidden else self.bssid

    def record_signal(self) -> None:
        if self.power_dbm is not None:
            self.signal_history = (self.signal_history + [self.power_dbm])[-12:]

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["band"] = self.band.value
        data["band_label"] = self.band.label
        data["security"] = self.security.to_dict()
        data["display_essid"] = self.display_essid
        data["client_count"] = len(self.client_macs)
        return data

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> AccessPoint:
        return cls(
            bssid=normalize_mac(data["bssid"]) or data["bssid"],
            essid=data.get("essid", ""),
            hidden=bool(data.get("hidden", False)),
            channel=data.get("channel"),
            band=Band(data.get("band", "unknown")),
            power_dbm=data.get("power_dbm"),
            beacons=int(data.get("beacons", 0)),
            data_packets=int(data.get("data_packets", 0)),
            speed_mbps=data.get("speed_mbps"),
            security=SecurityProfile.from_dict(data.get("security", {})),
            vendor=data.get("vendor"),
            client_macs=list(data.get("client_macs", [])),
            signal_history=list(data.get("signal_history", [])),
            first_seen=data.get("first_seen", ""),
            last_seen=data.get("last_seen", ""),
        )


@dataclass
class ScanSnapshot:
    interface: str = ""
    timestamp: str = field(default_factory=utc_now_iso)
    aps: dict[str, AccessPoint] = field(default_factory=dict)
    clients: dict[str, Client] = field(default_factory=dict)
    mock: bool = False

    def link_clients(self) -> None:
        for ap in self.aps.values():
            ap.client_macs = []
        for mac, client in self.clients.items():
            if client.bssid and client.bssid in self.aps:
                self.aps[client.bssid].client_macs.append(mac)
        for ap in self.aps.values():
            ap.client_macs.sort()

    def merge(self, newer: ScanSnapshot) -> ScanSnapshot:
        """Merge a newer scan into this snapshot, preserving history & first_seen."""
        for bssid, new_ap in newer.aps.items():
            if bssid in self.aps:
                old_ap = self.aps[bssid]
                new_ap.first_seen = old_ap.first_seen or new_ap.first_seen
                if new_ap.power_dbm is None:
                    new_ap.power_dbm = old_ap.power_dbm
                if not new_ap.security.authoritative_pmf and old_ap.security.authoritative_pmf:
                    new_ap.security = old_ap.security
                elif new_ap.security.pmf == PMFMode.UNKNOWN and old_ap.security.pmf != PMFMode.UNKNOWN:
                    new_ap.security.pmf = old_ap.security.pmf
                if not new_ap.essid and old_ap.essid:
                    new_ap.essid, new_ap.hidden = old_ap.essid, old_ap.hidden
                new_ap.signal_history = (
                    old_ap.signal_history + ([new_ap.power_dbm] if new_ap.power_dbm is not None else [])
                )[-12:]
            elif not new_ap.signal_history:
                new_ap.record_signal()
            self.aps[bssid] = new_ap
        for mac, new_cli in newer.clients.items():
            if mac in self.clients:
                old_cli = self.clients[mac]
                new_cli.first_seen = old_cli.first_seen or new_cli.first_seen
                if new_cli.pmf_capable is None:
                    new_cli.pmf_capable = old_cli.pmf_capable
                for essid in old_cli.probed_essids:
                    if essid not in new_cli.probed_essids:
                        new_cli.probed_essids.append(essid)
            self.clients[mac] = new_cli
        self.timestamp = newer.timestamp
        self.interface = newer.interface or self.interface
        self.link_clients()
        return self

    def channel_congestion(self) -> list[dict[str, Any]]:
        buckets: dict[tuple[str, int | None], dict[str, Any]] = {}
        for ap in self.aps.values():
            key = (ap.band.label, ap.channel)
            entry = buckets.setdefault(
                key,
                {
                    "band": ap.band.label,
                    "channel": ap.channel or 0,
                    "aps": 0,
                    "clients": 0,
                    "data_packets": 0,
                },
            )
            entry["aps"] += 1
            entry["clients"] += len(ap.client_macs)
            entry["data_packets"] += ap.data_packets
        return sorted(buckets.values(), key=lambda e: (e["band"], e["channel"]))

    def sorted_aps(self, sort_by: str = "power") -> list[AccessPoint]:
        if sort_by == "clients":
            return sorted(self.aps.values(), key=lambda a: (len(a.client_macs), a.power_dbm or -100), reverse=True)
        if sort_by == "channel":
            return sorted(self.aps.values(), key=lambda a: (a.band.value, a.channel or 0))
        if sort_by == "essid":
            return sorted(self.aps.values(), key=lambda a: a.display_essid.lower())
        return sorted(self.aps.values(), key=lambda a: a.power_dbm if a.power_dbm is not None else -100, reverse=True)

    def to_dict(self) -> dict[str, Any]:
        return {
            "interface": self.interface,
            "timestamp": self.timestamp,
            "mock": self.mock,
            "ap_count": len(self.aps),
            "client_count": len(self.clients),
            "associated_client_count": sum(1 for c in self.clients.values() if c.bssid),
            "aps": [ap.to_dict() for ap in self.sorted_aps()],
            "clients": [c.to_dict() for c in self.clients.values()],
            "congestion": self.channel_congestion(),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> ScanSnapshot:
        snap = cls(
            interface=data.get("interface", ""),
            timestamp=data.get("timestamp") or utc_now_iso(),
            mock=bool(data.get("mock", False)),
        )
        for ap_data in data.get("aps", []):
            ap = AccessPoint.from_dict(ap_data)
            snap.aps[ap.bssid] = ap
        for cli_data in data.get("clients", []):
            cli = Client.from_dict(cli_data)
            snap.clients[cli.mac] = cli
        snap.link_clients()
        return snap
