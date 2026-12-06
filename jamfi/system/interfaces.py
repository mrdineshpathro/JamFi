"""Wireless interface and PHY capability discovery via `iw` (with `iwconfig` fallback)."""

from __future__ import annotations

import re
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from jamfi.capture.models import Band, normalize_mac
from jamfi.system.process import CommandError, run_cmd

Runner = Callable[..., object]


@dataclass
class PhyCapabilities:
    phy: str
    supports_monitor: bool = False
    supported_bands: list[Band] = field(default_factory=list)
    channels: dict[str, list[int]] = field(default_factory=lambda: {"2.4": [], "5": [], "6": []})
    driver: str | None = None


@dataclass
class InterfaceInfo:
    name: str
    mac: str | None = None
    mode: str = "managed"
    phy: str | None = None
    state: str = "UNKNOWN"
    channel: int | None = None
    caps: PhyCapabilities | None = None

    @property
    def is_monitor(self) -> bool:
        return self.mode.lower() == "monitor"

    @property
    def supports_monitor(self) -> bool:
        if self.is_monitor:
            return True
        return bool(self.caps and self.caps.supports_monitor)

    def to_dict(self) -> dict[str, object]:
        return {
            "name": self.name,
            "mac": self.mac,
            "mode": self.mode,
            "phy": self.phy,
            "state": self.state,
            "channel": self.channel,
            "supports_monitor": self.supports_monitor,
            "driver": self.caps.driver if self.caps else None,
            "bands": [b.label for b in self.caps.supported_bands] if self.caps else [],
            "channels": self.caps.channels if self.caps else {},
        }


def get_driver(interface: str) -> str | None:
    driver_link = Path("/sys/class/net") / interface / "device" / "driver"
    try:
        return driver_link.resolve().name
    except OSError:
        return None


def parse_iw_dev(output: str) -> list[InterfaceInfo]:
    interfaces: list[InterfaceInfo] = []
    current_phy: str | None = None
    current: InterfaceInfo | None = None

    for raw_line in output.splitlines():
        stripped = raw_line.strip()
        indent = len(raw_line) - len(raw_line.lstrip())
        if indent == 0 and stripped.startswith("phy#"):
            current_phy = "phy" + stripped[4:].split()[0]
            current = None
            continue
        if stripped.startswith("Interface "):
            name = stripped.split(None, 1)[1].strip()
            current = InterfaceInfo(name=name, phy=current_phy)
            interfaces.append(current)
            continue
        if current is None:
            continue
        if stripped.startswith("addr "):
            current.mac = normalize_mac(stripped.split(None, 1)[1])
        elif stripped.startswith("type "):
            current.mode = stripped.split(None, 1)[1].strip().lower()
        elif stripped.startswith("channel "):
            m = re.match(r"channel\s+(\d+)", stripped)
            if m:
                current.channel = int(m.group(1))

    for iface in interfaces:
        try:
            link_info = Path("/sys/class/net") / iface.name / "operstate"
            if link_info.is_file():
                iface.state = link_info.read_text().strip().upper()
        except OSError:
            pass
    return interfaces


def parse_iw_phy(phy_name: str, output: str) -> PhyCapabilities:
    caps = PhyCapabilities(phy=phy_name)
    # Normalize phy#0 / phy0
    if phy_name.startswith("phy#"):
        caps.phy = "phy" + phy_name[4:]

    modes_match = re.search(r"Supported interface modes:(.*?)(?:\n\t\S|\n\n|\Z)", output, re.S)
    modes_block = modes_match.group(1) if modes_match else output
    caps.supports_monitor = "* monitor" in modes_block

    bands_seen: list[Band] = []
    current_band: Band | None = None
    for line in output.splitlines():
        bmatch = re.match(r"\s*Band\s+(\d+):", line)
        if bmatch:
            band_num = int(bmatch.group(1))
            current_band = {1: Band.GHZ_2_4, 2: Band.GHZ_5, 4: Band.GHZ_6}.get(band_num)
            if current_band and current_band not in bands_seen:
                bands_seen.append(current_band)
            continue
        if current_band is not None:
            # Modern iw: "* 2437.0 MHz [6] (20.0 dBm)"; older iw: "[6] (2437 MHz) ..."
            cmatch = re.search(r"\*\s*(\d+(?:\.\d+)?)\s*MHz\s*\[\s*(\d+)\s*\](.*)", line)
            if cmatch:
                freq, ch, flags = int(float(cmatch.group(1))), int(cmatch.group(2)), cmatch.group(3)
            else:
                cmatch = re.search(r"\[\s*(\d+)\]\s*\((\d+)\s*MHz\)(.*)", line)
                if not cmatch:
                    continue
                ch, freq, flags = int(cmatch.group(1)), int(cmatch.group(2)), cmatch.group(3)
            if "disabled" in flags.lower():
                continue
            real_band = Band.from_frequency(freq)
            if real_band != Band.UNKNOWN:
                key = real_band.value
                if ch not in caps.channels.setdefault(key, []):
                    caps.channels[key].append(ch)
                if real_band not in bands_seen:
                    bands_seen.append(real_band)
    caps.supported_bands = bands_seen
    for ch_list in caps.channels.values():
        ch_list.sort()
    return caps


def parse_iwconfig(output: str) -> list[InterfaceInfo]:
    interfaces: list[InterfaceInfo] = []
    for block in re.split(r"\n(?=\S)", output):
        if "IEEE 802.11" not in block:
            continue
        lines = block.splitlines()
        name = lines[0].split()[0]
        mode_m = re.search(r"Mode:(\S+)", block)
        mac_m = re.search(r"Access Point:\s*([0-9A-Fa-f:]{17})", block)
        interfaces.append(
            InterfaceInfo(
                name=name,
                mode=(mode_m.group(1).lower() if mode_m else "managed"),
                mac=normalize_mac(mac_m.group(1)) if mac_m else None,
            )
        )
    return interfaces


def list_interfaces(*, with_phy: bool = True) -> list[InterfaceInfo]:
    """Discover wireless interfaces via `iw`, falling back to `iwconfig` on older systems."""
    try:
        result = run_cmd(["iw", "dev"], timeout=5.0)
        interfaces = parse_iw_dev(result.stdout)  # type: ignore[attr-defined]
    except CommandError:
        try:
            result = run_cmd(["iwconfig"], timeout=5.0)
            return parse_iwconfig(result.stdout)  # type: ignore[attr-defined]
        except CommandError:
            return []

    if with_phy:
        phy_cache: dict[str, PhyCapabilities] = {}
        for iface in interfaces:
            if not iface.phy:
                continue
            if iface.phy not in phy_cache:
                try:
                    pres = run_cmd(["iw", "phy", iface.phy, "info"], timeout=5.0)
                    caps = parse_iw_phy(iface.phy, pres.stdout)  # type: ignore[attr-defined]
                except CommandError:
                    caps = PhyCapabilities(phy=iface.phy)
                phy_cache[iface.phy] = caps
            iface.caps = phy_cache[iface.phy]
            # Driver can differ per VIF on multi-VIF setups; prefer sysfs per interface
            drv = get_driver(iface.name)
            if drv and iface.caps.driver is None:
                iface.caps = PhyCapabilities(
                    phy=iface.caps.phy,
                    supports_monitor=iface.caps.supports_monitor,
                    supported_bands=list(iface.caps.supported_bands),
                    channels={k: list(v) for k, v in iface.caps.channels.items()},
                    driver=drv,
                )
    return interfaces
