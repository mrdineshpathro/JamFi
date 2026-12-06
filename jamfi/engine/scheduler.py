"""Adaptive per-adapter channel-dwell scheduler.

Replaces v1.0's one-process-per-target design (where every process ran `iwconfig channel`
on the SAME interface and corrupted each other's transmissions). Here:
  - Targets are grouped by (channel, band) per adapter.
  - The channel is set ONCE per hop, then all targets on that channel are serviced.
  - Busier channels (more associated clients / data frames) receive proportionally longer dwell.
  - Multiple adapters are scheduled independently and never change each other's channel.
"""

from __future__ import annotations

import math
import time
from dataclasses import dataclass, field

from jamfi.capture.models import Band


@dataclass
class TargetSpec:
    bssid: str
    channel: int | None
    band: Band = Band.UNKNOWN
    client_mac: str | None = None
    essid: str = ""
    priority: float = 1.0
    client_count: int = 0
    data_packets: int = 0

    @property
    def key(self) -> str:
        return f"{self.bssid}|{self.client_mac or '*'}"


@dataclass
class ChannelGroup:
    channel: int
    band: Band
    targets: list[TargetSpec] = field(default_factory=list)

    @property
    def weight(self) -> float:
        """Weight in [1.0, 2.5] favoring channels with active clients/data."""
        if not self.targets:
            return 1.0
        priority = max(t.priority for t in self.targets)
        clients = sum(t.client_count for t in self.targets)
        data = sum(t.data_packets for t in self.targets)
        activity = 0.35 * math.log1p(clients) + 0.15 * math.log1p(data)
        return max(0.5, min(2.5, priority * (1.0 + activity)))


@dataclass
class ChannelStep:
    adapter: str
    channel: int
    band: Band
    targets: list[TargetSpec]
    dwell_s: float
    channel_changed: bool
    hop_number: int


@dataclass
class AdapterStats:
    name: str
    current_channel: int | None = None
    current_band: Band = Band.UNKNOWN
    hops: int = 0
    bursts: int = 0
    packets_sent: int = 0
    channel_errors: int = 0
    degraded: bool = False
    last_error: str | None = None

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "current_channel": self.current_channel,
            "current_band": self.current_band.label,
            "hops": self.hops,
            "bursts": self.bursts,
            "packets_sent": self.packets_sent,
            "channel_errors": self.channel_errors,
            "degraded": self.degraded,
            "last_error": self.last_error,
        }


@dataclass
class _AdapterState:
    groups: list[ChannelGroup]
    idx: int = -1
    started: bool = False
    next_switch_at: float = 0.0


class ChannelScheduler:
    def __init__(
        self,
        adapters: dict[str, list[TargetSpec]],
        *,
        base_dwell_ms: int = 350,
        min_dwell_ms: int = 120,
        max_dwell_ms: int = 1200,
    ) -> None:
        if not adapters:
            raise ValueError("ChannelScheduler requires at least one adapter")
        self.base_dwell_s = base_dwell_ms / 1000.0
        self.min_dwell_s = min_dwell_ms / 1000.0
        self.max_dwell_s = max_dwell_ms / 1000.0
        self._states: dict[str, _AdapterState] = {}
        self.stats: dict[str, AdapterStats] = {name: AdapterStats(name=name) for name in adapters}
        for name, targets in adapters.items():
            self.update_targets(name, targets)

    @staticmethod
    def group_targets(targets: list[TargetSpec]) -> list[ChannelGroup]:
        """Group by (band, channel), skipping targets with unknown channel and sorting by frequency."""
        buckets: dict[tuple[Band, int], ChannelGroup] = {}
        for t in targets:
            if t.channel is None or t.channel <= 0:
                continue
            band = t.band if t.band != Band.UNKNOWN else Band.from_channel(t.channel)
            key = (band, t.channel)
            buckets.setdefault(key, ChannelGroup(channel=t.channel, band=band)).targets.append(t)
        return sorted(buckets.values(), key=lambda g: (g.band.value, g.channel))

    def update_targets(self, adapter: str, targets: list[TargetSpec]) -> None:
        if adapter not in self.stats:
            self.stats[adapter] = AdapterStats(name=adapter)
        groups = self.group_targets(targets)
        prev = self._states.get(adapter)
        idx = -1
        started = False
        if prev and prev.started and 0 <= prev.idx < len(prev.groups):
            old_ch = (prev.groups[prev.idx].band, prev.groups[prev.idx].channel)
            for i, g in enumerate(groups):
                if (g.band, g.channel) == old_ch:
                    idx = i - 1  # next tick advances to this same group if its dwell expired
                    started = True
                    break
        next_at = prev.next_switch_at if prev else 0.0
        self._states[adapter] = _AdapterState(groups=groups, idx=idx, started=started, next_switch_at=next_at)

    def dwell_for(self, group: ChannelGroup) -> float:
        return max(self.min_dwell_s, min(self.max_dwell_s, self.base_dwell_s * group.weight))

    def due_adapters(self, now: float | None = None) -> list[str]:
        now = time.monotonic() if now is None else now
        return [
            name
            for name, st in self._states.items()
            if st.groups and not self.stats[name].degraded and (not st.started or now >= st.next_switch_at)
        ]

    def tick(self, now: float | None = None) -> list[ChannelStep]:
        now = time.monotonic() if now is None else now
        steps: list[ChannelStep] = []
        for name in self.due_adapters(now):
            st = self._states[name]
            stats = self.stats[name]
            st.idx = (st.idx + 1) % len(st.groups)
            st.started = True
            group = st.groups[st.idx]
            dwell = self.dwell_for(group)
            changed = stats.current_channel != group.channel or stats.current_band != group.band
            if changed:
                stats.hops += 1
            stats.current_channel = group.channel
            stats.current_band = group.band
            st.next_switch_at = now + dwell
            steps.append(
                ChannelStep(
                    adapter=name,
                    channel=group.channel,
                    band=group.band,
                    targets=list(group.targets),
                    dwell_s=dwell,
                    channel_changed=changed,
                    hop_number=stats.hops,
                )
            )
        return steps

    def mark_channel_error(self, adapter: str, error: str, *, max_errors: int = 5) -> None:
        stats = self.stats[adapter]
        stats.channel_errors += 1
        stats.last_error = error
        if stats.channel_errors >= max_errors:
            stats.degraded = True
        # Retry current group after a brief backoff instead of hot-looping
        st = self._states[adapter]
        st.next_switch_at = time.monotonic() + min(5.0, 0.5 * stats.channel_errors)

    def recover_adapter(self, adapter: str) -> None:
        stats = self.stats[adapter]
        stats.degraded = False
        stats.channel_errors = 0
        stats.last_error = None

    def active_channel_count(self) -> int:
        return sum(len(st.groups) for st in self._states.values())

    def summary(self) -> dict[str, object]:
        return {
            "adapters": [s.to_dict() for s in self.stats.values()],
            "channel_groups": {
                name: [
                    {
                        "channel": g.channel,
                        "band": g.band.label,
                        "dwell_ms": round(self.dwell_for(g) * 1000),
                        "weight": round(g.weight, 2),
                        "targets": [t.bssid for t in g.targets],
                    }
                    for g in st.groups
                ]
                for name, st in self._states.items()
            },
        }
