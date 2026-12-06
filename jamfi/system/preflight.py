"""Preflight diagnostics: OS, privileges, binaries, PHY capabilities, conflicts, injection test."""

from __future__ import annotations

import platform
import shutil
from dataclasses import asdict, dataclass, field
from typing import Any

from jamfi.system.interfaces import list_interfaces
from jamfi.system.monitor import check_interfering_processes
from jamfi.system.privileges import missing_capabilities, privilege_hint
from jamfi.system.process import run_cmd

REQUIRED_BINARIES = ["iw", "airmon-ng", "airodump-ng", "aireplay-ng"]
OPTIONAL_BINARIES = ["iwconfig", "ip"]


@dataclass
class CheckItem:
    name: str
    ok: bool
    detail: str
    required: bool = True
    hint: str = ""


@dataclass
class PreflightReport:
    checks: list[CheckItem] = field(default_factory=list)
    interfaces: list[dict[str, Any]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks if c.required)

    def to_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "checks": [asdict(c) for c in self.checks], "interfaces": self.interfaces}


def run_preflight(*, injection_test_iface: str | None = None) -> PreflightReport:
    report = PreflightReport()
    is_linux = platform.system() == "Linux"
    report.checks.append(
        CheckItem(
            "Operating system",
            is_linux,
            f"{platform.system()} {platform.release()}",
            required=True,
            hint="Monitor mode + packet injection require Linux (Kali/Ubuntu recommended).",
        )
    )

    missing_caps = missing_capabilities()
    report.checks.append(
        CheckItem(
            "Privileges",
            not missing_caps,
            "root / capabilities OK" if not missing_caps else f"missing {', '.join(missing_caps)}",
            required=True,
            hint=privilege_hint(),
        )
    )

    for binary in REQUIRED_BINARIES + OPTIONAL_BINARIES:
        path = shutil.which(binary)
        required = binary in REQUIRED_BINARIES
        report.checks.append(
            CheckItem(
                f"Binary: {binary}",
                path is not None,
                path or "not found",
                required=required,
                hint="" if path else "sudo apt-get update && sudo apt-get install -y aircrack-ng iw wireless-tools",
            )
        )

    try:
        import scapy  # noqa: F401

        report.checks.append(CheckItem("Scapy backend", True, getattr(scapy, "__version__", "installed")))
    except ImportError:
        report.checks.append(
            CheckItem("Scapy backend", False, "not installed", required=False, hint="pip install scapy")
        )

    ifaces = list_interfaces() if is_linux else []
    report.interfaces = [i.to_dict() for i in ifaces]
    monitor_capable = [i for i in ifaces if i.supports_monitor]
    report.checks.append(
        CheckItem(
            "Wireless interfaces",
            bool(monitor_capable),
            (
                f"{len(monitor_capable)} monitor-capable ({', '.join(i.name for i in monitor_capable)})"
                if monitor_capable
                else "none detected with monitor support"
            ),
            required=True,
            hint="Connect a monitor-mode USB adapter (e.g. MediaTek mt7612u/mt7921au Alfa AWUS036ACM/AXML).",
        )
    )

    if is_linux and not missing_caps:
        conflicts = check_interfering_processes()
        names = ", ".join(f"{p.name}({p.pid})" for p in conflicts)
        report.checks.append(
            CheckItem(
                "Interfering services",
                not conflicts,
                names or "none",
                required=False,
                hint="May reset channels during capture; pass --kill-interfering only if you accept losing managed Wi-Fi.",
            )
        )

    if injection_test_iface:
        res = run_cmd(["aireplay-ng", "--test", injection_test_iface], timeout=15.0)
        out = (res.stdout or "") + (res.stderr or "")  # type: ignore[attr-defined]
        ok = res.returncode == 0 and "Injection is working!" in out  # type: ignore[attr-defined]
        summary = "Injection is working!" if ok else out.strip().splitlines()[-1] if out.strip() else "failed"
        report.checks.append(
            CheckItem(
                f"Packet injection ({injection_test_iface})",
                ok,
                summary,
                required=False,
                hint="Driver may support monitor mode but not injection; try a supported USB chipset.",
            )
        )

    return report
