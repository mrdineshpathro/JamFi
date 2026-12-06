from pathlib import Path

import pytest

from jamfi.config import (
    DEFAULT_TOML_TEMPLATE,
    AppConfig,
    ConfigError,
    config_to_dict,
    load_config,
    validate_config,
)

REPO_ROOT = Path(__file__).resolve().parents[1]


def test_default_config_is_valid():
    cfg = validate_config(AppConfig())
    assert cfg.audit.max_duration > 0
    assert cfg.safety.allow_bssids == []
    assert config_to_dict(cfg)["scan"]["band"] == "all"


def test_default_template_and_profiles(tmp_path: Path):
    toml_path = tmp_path / "jamfi.toml"
    toml_path.write_text(DEFAULT_TOML_TEMPLATE)
    base = load_config(toml_path)
    assert base.audit.backend == "aireplay"

    lab = load_config(toml_path, profile="lab-resilience")
    assert lab.audit.backend == "scapy"
    assert lab.audit.max_duration == 30
    assert lab.audit.burst_packets == 16

    with pytest.raises(ConfigError, match="not found"):
        load_config(toml_path, profile="does-not-exist")


def test_legacy_repo_config_ini_loads_safely():
    cfg = load_config(REPO_ROOT / "config.ini")
    assert cfg.scan.duration == 10
    # Legacy infinite deauth_packets=0 must NOT disable the hard packet cap
    assert cfg.audit.max_packets_per_target > 0
    assert cfg.safety.allow_bssids == []


def test_unknown_option_and_invalid_values(tmp_path: Path):
    bad_unknown = tmp_path / "bad.toml"
    bad_unknown.write_text("[scan]\nnot_a_real_key = 5\n")
    with pytest.raises(ConfigError, match="Unknown option"):
        load_config(bad_unknown)

    bad_dwell = tmp_path / "dwell.toml"
    bad_dwell.write_text("[audit]\ndwell_ms = 5\n")
    with pytest.raises(ConfigError, match="dwell_ms"):
        load_config(bad_dwell)

    bad_backend = tmp_path / "backend.toml"
    bad_backend.write_text('[audit]\nbackend = "flood-everything"\n')
    with pytest.raises(ConfigError, match="backend"):
        load_config(bad_backend)

    with pytest.raises(ConfigError, match="not found"):
        load_config(tmp_path / "missing.toml")
