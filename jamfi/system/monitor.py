"""Reliable monitor-mode lifecycle with before/after VIF discovery and guaranteed restore."""

from __future__ import annotations

import atexit
import logging
from dataclasses import dataclass
from types import TracebackType

from jamfi.capture.models import Band, channel_to_freq
from jamfi.system.interfaces import InterfaceInfo, list_interfaces
from jamfi.system.process import CommandError, run_cmd

log = logging.getLogger(__name__)


class MonitorModeError(RuntimeError):
    pass


@dataclass
class InterferingProcess:
    pid: int
    name: str


def check_interfering_processes() -> list[InterferingProcess]:
    """Detect processes known to reset channels/monitor mode (NetworkManager, wpa_supplicant, dhclient)."""
    suspects = {"NetworkManager", "wpa_supplicant", "dhclient", "wicd", "iwd", "connman"}
    found: list[InterferingProcess] = []
    try:
        res = run_cmd(["airmon-ng", "check"], timeout=5.0)
        for line in res.stdout.splitlines():  # type: ignore[attr-defined]
            parts = line.split()
            if len(parts) == 2 and parts[0].isdigit() and parts[1] in suspects:
                found.append(InterferingProcess(int(parts[0]), parts[1]))
        return found
    except CommandError:
        pass

    import os

    proc_root = "/proc"
    for entry in os.listdir(proc_root):
        if not entry.isdigit():
            continue
        try:
            with open(f"{proc_root}/{entry}/comm") as fh:
                comm = fh.read().strip()
            if comm in suspects:
                found.append(InterferingProcess(int(entry), comm))
        except OSError:
            continue
    return sorted(found, key=lambda p: p.pid)


def set_channel(interface: str, channel: int, band: Band = Band.UNKNOWN) -> None:
    """Set channel on a monitor interface using `iw set freq` with `iwconfig` fallback."""
    freq = channel_to_freq(channel, band)
    if freq is None:
        raise MonitorModeError(f"Cannot map channel {channel} ({band.label}) to a valid frequency")
    try:
        run_cmd(["iw", "dev", interface, "set", "freq", str(freq)], timeout=4.0, check=True)
        return
    except CommandError as iw_exc:
        log.debug("iw set freq failed (%s); trying iwconfig fallback", iw_exc)
    try:
        run_cmd(["iwconfig", interface, "channel", str(channel)], timeout=4.0, check=True)
    except CommandError as iwc_exc:
        raise MonitorModeError(
            f"Failed to set {interface} to channel {channel} ({freq} MHz): {iwc_exc.stderr}"
        ) from iwc_exc


class MonitorSession:
    """Context manager that enters monitor mode and always restores managed state on exit/crash.

    Fixes v1.0's blind `interface + "mon"` assumption by diffing `iw dev` before and after
    `airmon-ng start` and verifying the interface actually switched to type `monitor`.
    """

    def __init__(
        self,
        interface: str,
        *,
        kill_interfering: bool = False,
        already_running: bool = False,
    ) -> None:
        self.requested = interface
        self.kill_interfering = kill_interfering
        self.mon_iface: str | None = None
        self.original_iface: InterfaceInfo | None = None
        self._owns_monitor = False
        self._closed = False
        if already_running:
            self.mon_iface = interface

    @property
    def interfering(self) -> list[InterferingProcess]:
        return check_interfering_processes()

    def start(self) -> str:
        if self.mon_iface:
            return self.mon_iface

        before = {i.name: i for i in list_interfaces(with_phy=False)}
        orig = before.get(self.requested)
        if orig is None:
            raise MonitorModeError(f"Wireless interface '{self.requested}' not found (see `jamfi check`)")
        self.original_iface = orig

        if orig.is_monitor:
            log.info("%s is already in monitor mode; reusing without taking ownership", orig.name)
            self.mon_iface = orig.name
            self._owns_monitor = False
            return self.mon_iface

        if self.kill_interfering:
            log.warning("Running airmon-ng check kill (requested via --kill-interfering)")
            run_cmd(["airmon-ng", "check", "kill"], timeout=10.0)

        res = run_cmd(["airmon-ng", "start", self.requested], timeout=20.0)
        if res.returncode != 0:  # type: ignore[attr-defined]
            raise MonitorModeError(
                f"airmon-ng start {self.requested} failed (rc={res.returncode}): "  # type: ignore[attr-defined]
                f"{res.stderr.strip() or res.stdout.strip()}"  # type: ignore[attr-defined]
            )

        after = {i.name: i for i in list_interfaces(with_phy=False)}
        # 1. New interface in monitor mode (e.g. wlan0 -> wlan0mon)
        for name, info in after.items():
            if name not in before and info.is_monitor:
                self.mon_iface = name
                break
        # 2. Same name switched to monitor mode (some drivers rename in place)
        if self.mon_iface is None:
            same = after.get(self.requested)
            if same and same.is_monitor:
                self.mon_iface = same.name
        # 3. Any interface that transitioned from non-monitor to monitor
        if self.mon_iface is None:
            for name, info in after.items():
                if info.is_monitor and (name not in before or not before[name].is_monitor):
                    self.mon_iface = name
                    break

        if self.mon_iface is None:
            raise MonitorModeError(
                f"airmon-ng completed but no monitor interface appeared for {self.requested}. "
                "Check driver monitor-mode support with `jamfi check`."
            )

        self._owns_monitor = True
        atexit.register(self._atexit_stop)
        log.info("Monitor mode active on %s (from %s)", self.mon_iface, self.requested)
        return self.mon_iface

    def stop(self) -> None:
        if self._closed or not self.mon_iface or not self._owns_monitor:
            self._closed = True
            return
        self._closed = True
        atexit.unregister(self._atexit_stop)
        mon = self.mon_iface
        log.info("Stopping monitor mode on %s", mon)
        try:
            run_cmd(["airmon-ng", "stop", mon], timeout=15.0, check=True)
            return
        except CommandError as exc:
            log.warning("airmon-ng stop failed (%s); attempting manual VIF teardown", exc)
        # Fallback: delete monitor VIF and restore original interface to managed + up
        orig_name = self.original_iface.name if self.original_iface else self.requested
        if mon != orig_name:
            run_cmd(["iw", "dev", mon, "del"], timeout=5.0)
        else:
            run_cmd(["iw", "dev", mon, "set", "type", "managed"], timeout=5.0)
        run_cmd(["ip", "link", "set", orig_name, "up"], timeout=5.0)

    def _atexit_stop(self) -> None:
        try:
            self.stop()
        except Exception:  # noqa: BLE001 - never raise inside atexit
            log.exception("Failed to restore wireless interface during atexit")

    def __enter__(self) -> str:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        self.stop()
