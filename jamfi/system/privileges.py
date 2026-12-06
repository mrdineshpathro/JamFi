"""Privilege checks supporting both root and fine-grained Linux capabilities."""

from __future__ import annotations

import os
from pathlib import Path

CAP_NET_ADMIN = 12
CAP_NET_RAW = 13


def is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def effective_caps() -> int | None:
    status = Path("/proc/self/status")
    if not status.is_file():
        return None
    try:
        for line in status.read_text().splitlines():
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    except (OSError, ValueError, IndexError):
        return None
    return None


def missing_capabilities() -> list[str]:
    if is_root():
        return []
    caps = effective_caps()
    if caps is None:
        return ["root (or CAP_NET_ADMIN + CAP_NET_RAW)"]
    missing: list[str] = []
    if not (caps & (1 << CAP_NET_ADMIN)):
        missing.append("CAP_NET_ADMIN")
    if not (caps & (1 << CAP_NET_RAW)):
        missing.append("CAP_NET_RAW")
    return missing


def has_wireless_privileges() -> bool:
    return not missing_capabilities()


def privilege_hint() -> str:
    return (
        "Run with sudo (e.g. `sudo jamfi ...`), or grant capabilities to the Python interpreter: "
        "`sudo setcap cap_net_raw,cap_net_admin+eip $(readlink -f $(which python3))`"
    )


def require_wireless_privileges(*, mock: bool = False) -> None:
    if mock:
        return
    missing = missing_capabilities()
    if missing:
        raise PermissionError(
            f"Insufficient privileges for raw 802.11 access (missing: {', '.join(missing)}). {privilege_hint()}"
        )
