"""Configuration loading: modern `jamfi.toml` profiles + legacy `config.ini` compatibility."""

from __future__ import annotations

import configparser
import logging
from dataclasses import asdict, dataclass, field, fields
from pathlib import Path
from typing import Any, ClassVar, Protocol, TypeVar

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover - Python 3.10
    import tomli as tomllib  # type: ignore[no-redef]

log = logging.getLogger(__name__)

VALID_BACKENDS = {"aireplay", "scapy", "mock"}
VALID_FRAME_TYPES = {"deauth", "disassoc"}
VALID_SORT_KEYS = {"power", "clients", "channel", "essid"}


@dataclass
class ScanConfig:
    duration: float = 15.0
    band: str = "all"  # all | 2.4 | 5 | 6
    sort_by: str = "power"


@dataclass
class AuditConfig:
    burst_packets: int = 32
    burst_interval_ms: int = 100
    dwell_ms: int = 350
    max_duration: float = 60.0
    max_packets_per_target: int = 2000
    backend: str = "aireplay"  # aireplay | scapy | mock
    frame_type: str = "deauth"  # deauth | disassoc
    reason_code: int = 7  # Class 3 frame received from nonassociated STA
    verify_reconnect: bool = True
    handshake_capture: bool = False
    retry_delay: float = 2.0


@dataclass
class SafetyConfig:
    allow_bssids: list[str] = field(default_factory=list)
    allow_essids: list[str] = field(default_factory=list)
    deny_bssids: list[str] = field(default_factory=list)
    deny_essids: list[str] = field(default_factory=list)
    require_confirmation: bool = True


@dataclass
class UIConfig:
    show_banner: bool = True
    color: bool = True
    refresh_hz: float = 2.0


@dataclass
class WebConfig:
    host: str = "127.0.0.1"
    port: int = 8765
    token: str = ""  # auto-generated per launch when empty


@dataclass
class AppConfig:
    oui_file: str | None = None
    session_dir: str = "sessions"
    report_dir: str = "reports"
    scan: ScanConfig = field(default_factory=ScanConfig)
    audit: AuditConfig = field(default_factory=AuditConfig)
    safety: SafetyConfig = field(default_factory=SafetyConfig)
    ui: UIConfig = field(default_factory=UIConfig)
    web: WebConfig = field(default_factory=WebConfig)


class _DataclassInstance(Protocol):
    __dataclass_fields__: ClassVar[dict[str, Any]]


T = TypeVar("T", bound=_DataclassInstance)


class ConfigError(ValueError):
    pass


def _coerce_section(cls: type[T], data: dict[str, Any]) -> T:
    valid = {f.name: f for f in fields(cls)}
    unknown = set(data) - set(valid)
    if unknown:
        raise ConfigError(f"Unknown option(s) in [{cls.__name__}]: {', '.join(sorted(unknown))}")
    kwargs: dict[str, Any] = {}
    for name, value in data.items():
        default_val = getattr(cls(), name)
        if isinstance(default_val, bool) and not isinstance(value, bool):
            value = value.lower() in {"true", "yes", "1", "on"} if isinstance(value, str) else bool(value)
        elif isinstance(default_val, list) and isinstance(value, str):
            value = [v.strip() for v in value.split(",") if v.strip()]
        kwargs[name] = value
    return cls(**kwargs)  # type: ignore[arg-type]


def validate_config(cfg: AppConfig) -> AppConfig:
    if cfg.scan.duration <= 0:
        raise ConfigError("scan.duration must be > 0")
    if cfg.scan.sort_by not in VALID_SORT_KEYS:
        raise ConfigError(f"scan.sort_by must be one of {sorted(VALID_SORT_KEYS)}")
    if cfg.scan.band.lower() not in {"all", "both", "2.4", "5", "6", "a", "bg", "abg"}:
        raise ConfigError("scan.band must be one of: all, 2.4, 5, 6")
    a = cfg.audit
    if a.burst_packets <= 0:
        raise ConfigError("audit.burst_packets must be > 0")
    if not (20 <= a.dwell_ms <= 10_000):
        raise ConfigError("audit.dwell_ms must be between 20 and 10000 ms")
    if a.burst_interval_ms < 0:
        raise ConfigError("audit.burst_interval_ms must be >= 0")
    if a.max_duration <= 0 or a.max_packets_per_target <= 0:
        raise ConfigError("audit.max_duration and audit.max_packets_per_target must be > 0")
    if a.backend not in VALID_BACKENDS:
        raise ConfigError(f"audit.backend must be one of {sorted(VALID_BACKENDS)}")
    if a.frame_type not in VALID_FRAME_TYPES:
        raise ConfigError(f"audit.frame_type must be one of {sorted(VALID_FRAME_TYPES)}")
    if not (0 <= a.reason_code <= 65535):
        raise ConfigError("audit.reason_code must be in 0..65535")
    if not (0.2 <= cfg.ui.refresh_hz <= 30.0):
        raise ConfigError("ui.refresh_hz must be between 0.2 and 30")
    if not (1 <= cfg.web.port <= 65535):
        raise ConfigError("web.port must be in 1..65535")
    return cfg


def _from_toml_data(data: dict[str, Any], profile: str | None = None) -> AppConfig:
    if profile:
        profiles = data.get("profiles", {})
        if profile not in profiles:
            raise ConfigError(f"Profile '{profile}' not found (available: {', '.join(sorted(profiles)) or 'none'})")
        overlay = profiles[profile]
        merged: dict[str, Any] = {k: v for k, v in data.items() if k != "profiles"}
        for section, values in overlay.items():
            if isinstance(values, dict) and isinstance(merged.get(section), dict):
                merged[section] = {**merged[section], **values}
            else:
                merged[section] = values
        data = merged

    cfg = AppConfig(
        oui_file=data.get("oui_file"),
        session_dir=data.get("session_dir", "sessions"),
        report_dir=data.get("report_dir", "reports"),
        scan=_coerce_section(ScanConfig, data.get("scan", {})),
        audit=_coerce_section(AuditConfig, data.get("audit", {})),
        safety=_coerce_section(SafetyConfig, data.get("safety", {})),
        ui=_coerce_section(UIConfig, data.get("ui", {})),
        web=_coerce_section(WebConfig, data.get("web", {})),
    )
    return validate_config(cfg)


def _from_legacy_ini(path: Path) -> AppConfig:
    parser = configparser.ConfigParser()
    parser.read(path)
    cfg = AppConfig()
    log.warning("Loaded legacy config.ini; consider migrating with `jamfi init` to jamfi.toml")
    if parser.has_section("Settings"):
        cfg.scan.duration = parser.getfloat("Settings", "scan_duration", fallback=cfg.scan.duration)
        legacy_pkts = parser.getint("Settings", "deauth_packets", fallback=0)
        if legacy_pkts > 0:
            cfg.audit.burst_packets = legacy_pkts
        elif legacy_pkts == 0:
            log.info(
                "Legacy deauth_packets=0 (infinite) replaced by bounded bursts + max_duration=%.0fs",
                cfg.audit.max_duration,
            )
        cfg.audit.retry_delay = parser.getfloat("Settings", "retry_delay", fallback=cfg.audit.retry_delay)
        if parser.getboolean("Settings", "auto_select_all", fallback=False):
            log.warning("Legacy auto_select_all=true is ignored for safety; explicit allowlists are now required.")
    if parser.has_section("Advanced"):
        cfg.ui.show_banner = parser.getboolean("Advanced", "show_banner", fallback=cfg.ui.show_banner)
    return validate_config(cfg)


def load_config(path: str | Path | None = None, *, profile: str | None = None) -> AppConfig:
    if path is not None:
        p = Path(path)
        if not p.is_file():
            raise ConfigError(f"Config file not found: {p}")
        if p.suffix.lower() == ".ini":
            return _from_legacy_ini(p)
        with p.open("rb") as fh:
            return _from_toml_data(tomllib.load(fh), profile=profile)

    for candidate in (Path("jamfi.toml"), Path("config.ini")):
        if candidate.is_file():
            return load_config(candidate, profile=profile)
    if profile:
        raise ConfigError(f"Profile '{profile}' requested but no jamfi.toml exists (run `jamfi init`)")
    return AppConfig()


def config_to_dict(cfg: AppConfig) -> dict[str, Any]:
    return asdict(cfg)


DEFAULT_TOML_TEMPLATE = """\
# JamFi 2.0 configuration — authorized auditing only
# session_dir = "sessions"
# report_dir = "reports"
# oui_file = "/usr/share/wireshark/manuf"   # optional full IEEE OUI / manuf database

[scan]
duration = 15          # seconds
band = "all"           # all | 2.4 | 5 | 6
sort_by = "power"      # power | clients | channel | essid

[audit]
backend = "aireplay"   # aireplay | scapy | mock
frame_type = "deauth"  # deauth | disassoc
reason_code = 7
burst_packets = 32
burst_interval_ms = 100
dwell_ms = 350         # channel dwell time per scheduler cycle
max_duration = 60      # hard session ceiling in seconds (never infinite)
max_packets_per_target = 2000
verify_reconnect = true
handshake_capture = false
retry_delay = 2.0

[safety]
allow_bssids = []      # e.g. ["70:A7:41:12:34:56"]
allow_essids = []      # e.g. ["HomeLab-*"]
deny_bssids = []       # hard block — never overridden
deny_essids = []       # hard block — never overridden
require_confirmation = true

[ui]
show_banner = true
color = true
refresh_hz = 2.0

[web]
host = "127.0.0.1"     # use 0.0.0.0 only behind a trusted proxy / container preview
port = 8765
token = ""             # empty = auto-generate random token on startup

[profiles.passive-recon]
[profiles.passive-recon.scan]
duration = 30

[profiles.lab-resilience]
[profiles.lab-resilience.audit]
backend = "scapy"
burst_packets = 16
dwell_ms = 250
max_duration = 30

[profiles.dual-adapter]
[profiles.dual-adapter.audit]
dwell_ms = 500
"""
