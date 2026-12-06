"""Deauthentication-resilience verification and per-target verdict classification."""

from __future__ import annotations

import statistics
import time
from dataclasses import dataclass, field
from enum import Enum
from typing import Any

from jamfi.capture.models import AccessPoint, PMFMode


class ResilienceVerdict(str, Enum):
    PENDING = "pending"
    VULNERABLE = "vulnerable"
    PARTIALLY_PROTECTED = "partially_protected"
    PROTECTED = "protected"
    NOT_APPLICABLE = "not_applicable"
    INCONCLUSIVE = "inconclusive"

    @property
    def label(self) -> str:
        return {
            "pending": "Testing…",
            "vulnerable": "Vulnerable",
            "partially_protected": "Partially Protected",
            "protected": "Protected",
            "not_applicable": "N/A (Open/OWE)",
            "inconclusive": "Inconclusive",
        }[self.value]


@dataclass
class TargetVerification:
    bssid: str
    essid: str = ""
    channel: int | None = None
    band: str = ""
    client_mac: str | None = None  # None = broadcast / all associated clients
    bursts: int = 0
    packets_sent: int = 0
    first_burst_at: float | None = None
    last_burst_at: float | None = None
    disconnects: dict[str, int] = field(default_factory=dict)
    reconnects: dict[str, int] = field(default_factory=dict)
    latencies_s: list[float] = field(default_factory=list)
    handshakes: set[str] = field(default_factory=set)
    verdict: ResilienceVerdict = ResilienceVerdict.PENDING
    notes: list[str] = field(default_factory=list)
    _pending_disconnect: dict[str, float] = field(default_factory=dict, repr=False)

    def record_burst(self, count: int, ts: float | None = None) -> None:
        ts = time.monotonic() if ts is None else ts
        if self.first_burst_at is None:
            self.first_burst_at = ts
        self.last_burst_at = ts
        self.bursts += 1
        self.packets_sent += count

    def record_disconnect(self, client_mac: str | None, ts: float | None = None) -> None:
        ts = time.monotonic() if ts is None else ts
        key = client_mac or "broadcast"
        self.disconnects[key] = self.disconnects.get(key, 0) + 1
        self._pending_disconnect[key] = ts

    def record_reconnect(self, client_mac: str, ts: float | None = None) -> None:
        ts = time.monotonic() if ts is None else ts
        self.reconnects[client_mac] = self.reconnects.get(client_mac, 0) + 1
        disc_ts = self._pending_disconnect.pop(client_mac, None)
        if disc_ts is None:
            # Match an untagged/broadcast disconnect if we saw one recently
            disc_ts = self._pending_disconnect.pop("broadcast", None)
        if disc_ts is not None and 0 <= ts - disc_ts <= 60.0:
            self.latencies_s.append(round(ts - disc_ts, 3))

    def record_handshake(self, client_mac: str) -> None:
        self.handshakes.add(client_mac)

    @property
    def is_conclusive(self) -> bool:
        return self.verdict in {
            ResilienceVerdict.VULNERABLE,
            ResilienceVerdict.PARTIALLY_PROTECTED,
            ResilienceVerdict.PROTECTED,
            ResilienceVerdict.NOT_APPLICABLE,
        }

    @property
    def mean_reconnect_s(self) -> float | None:
        return round(statistics.mean(self.latencies_s), 3) if self.latencies_s else None

    def classify(self, ap: AccessPoint) -> ResilienceVerdict:
        self.notes = []
        if ap.security.is_open:
            self.verdict = ResilienceVerdict.NOT_APPLICABLE
            self.notes.append("Open/OWE network: authentication deauth resilience is not applicable.")
            return self.verdict

        reconnected_clients = set(self.reconnects) | self.handshakes
        if reconnected_clients:
            associated = set(ap.client_macs)
            unaffected = associated - reconnected_clients
            if ap.security.pmf == PMFMode.CAPABLE and len(associated) > 1 and unaffected:
                self.verdict = ResilienceVerdict.PARTIALLY_PROTECTED
                self.notes.append(
                    f"{len(reconnected_clients)} client(s) disconnected/reconnected while "
                    f"{len(unaffected)} PMF-negotiating client(s) stayed connected."
                )
            else:
                self.verdict = ResilienceVerdict.VULNERABLE
                self.notes.append(
                    "Unauthenticated management frames forced client disconnect/reconnect"
                    + (" and exposed a full 4-way handshake." if self.handshakes else ".")
                )
            return self.verdict

        if self.packets_sent == 0:
            self.verdict = ResilienceVerdict.INCONCLUSIVE
            self.notes.append("No test bursts were transmitted.")
        elif ap.security.pmf == PMFMode.REQUIRED or ap.security.deauth_effective_expected is False:
            self.verdict = ResilienceVerdict.PROTECTED
            self.notes.append(
                f"{ap.security.pmf.label}: unauthenticated deauth/disassoc frames were ignored as expected."
            )
        elif not ap.client_macs and self.client_mac is None:
            self.verdict = ResilienceVerdict.INCONCLUSIVE
            self.notes.append("No associated clients observed; cannot confirm disconnect protection.")
        else:
            self.verdict = ResilienceVerdict.INCONCLUSIVE
            self.notes.append(
                "No client reconnect observed, but PMF is not confirmed required — verify range, channel lock, "
                "and client support before concluding protection."
            )
        return self.verdict

    def to_dict(self) -> dict[str, Any]:
        return {
            "bssid": self.bssid,
            "essid": self.essid,
            "channel": self.channel,
            "band": self.band,
            "client_mac": self.client_mac,
            "bursts": self.bursts,
            "packets_sent": self.packets_sent,
            "disconnects": dict(self.disconnects),
            "reconnects": dict(self.reconnects),
            "reconnect_count": sum(self.reconnects.values()),
            "handshake_clients": sorted(self.handshakes),
            "latencies_s": list(self.latencies_s),
            "mean_reconnect_s": self.mean_reconnect_s,
            "verdict": self.verdict.value,
            "verdict_label": self.verdict.label,
            "notes": list(self.notes),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> TargetVerification:
        tv = cls(
            bssid=data["bssid"],
            essid=data.get("essid", ""),
            channel=data.get("channel"),
            band=data.get("band", ""),
            client_mac=data.get("client_mac"),
            bursts=int(data.get("bursts", 0)),
            packets_sent=int(data.get("packets_sent", 0)),
            disconnects={k: int(v) for k, v in data.get("disconnects", {}).items()},
            reconnects={k: int(v) for k, v in data.get("reconnects", {}).items()},
            latencies_s=[float(x) for x in data.get("latencies_s", [])],
            handshakes=set(data.get("handshake_clients", [])),
            verdict=ResilienceVerdict(data.get("verdict", "pending")),
            notes=list(data.get("notes", [])),
        )
        return tv
