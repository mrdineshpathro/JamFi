from subprocess import CompletedProcess
from unittest.mock import patch

import pytest

from jamfi.capture.models import Band
from jamfi.system.interfaces import InterfaceInfo, parse_iw_dev, parse_iw_phy
from jamfi.system.monitor import MonitorModeError, MonitorSession, set_channel
from jamfi.system.process import CommandError

IW_DEV_SAMPLE = """phy#0
	Unnamed/non-netdev interface
		wdev 0x2
		addr 00:11:22:33:44:55
		type P2P-device
	Interface wlan0
		ifindex 3
		wdev 0x1
		addr 70:a7:41:aa:bb:cc
		type managed
		channel 6 (2437 MHz), width: 20 MHz, center1: 2437 MHz
		txpower 20.00 dBm
phy#1
	Interface wlan1
		ifindex 4
		wdev 0x100000001
		addr 24:0a:c4:11:22:33
		type monitor
		channel 36 (5180 MHz), width: 20 MHz (no HT), center1: 5180 MHz
"""

IW_PHY_SAMPLE = """Wiphy phy0
	wiphy index: 0
	max # scan SSIDs: 4
	Supported interface modes:
		 * IBSS
		 * managed
		 * AP
		 * monitor
		 * mesh point
	Band 1:
		Capabilities: 0x11ef
		Frequencies:
			* 2412.0 MHz [1] (20.0 dBm)
			* 2417.0 MHz [2] (20.0 dBm)
			* 2437.0 MHz [6] (20.0 dBm)
			* 2462.0 MHz [11] (20.0 dBm)
			* 2484.0 MHz [14] (disabled)
	Band 2:
		Frequencies:
			* 5180.0 MHz [36] (20.0 dBm)
			* 5200.0 MHz [40] (20.0 dBm) (no IR)
			* 5745.0 MHz [149] (20.0 dBm)
	Band 4:
		Frequencies:
			* 5955.0 MHz [1] (20.0 dBm)
			* 6135.0 MHz [37] (20.0 dBm)
"""


def test_parse_iw_dev():
    ifaces = parse_iw_dev(IW_DEV_SAMPLE)
    assert len(ifaces) == 2
    assert ifaces[0].name == "wlan0"
    assert ifaces[0].phy == "phy0"
    assert ifaces[0].mac == "70:A7:41:AA:BB:CC"
    assert ifaces[0].mode == "managed"
    assert ifaces[0].channel == 6
    assert ifaces[1].name == "wlan1"
    assert ifaces[1].is_monitor is True


def test_parse_iw_phy_bands_and_disabled_channels():
    caps = parse_iw_phy("phy0", IW_PHY_SAMPLE)
    assert caps.supports_monitor is True
    assert set(caps.supported_bands) == {Band.GHZ_2_4, Band.GHZ_5, Band.GHZ_6}
    assert caps.channels["2.4"] == [1, 2, 6, 11]  # ch 14 disabled
    assert caps.channels["5"] == [36, 40, 149]
    assert caps.channels["6"] == [1, 37]


def _rc(cmd, rc=0, out="", err=""):
    return CompletedProcess(cmd, rc, out, err)


def test_monitor_session_reuses_existing_monitor_without_teardown():
    existing = InterfaceInfo(name="wlan0mon", mode="monitor")
    with (
        patch("jamfi.system.monitor.list_interfaces", return_value=[existing]),
        patch("jamfi.system.monitor.run_cmd") as run_mock,
    ):
        with MonitorSession("wlan0mon") as mon:
            assert mon == "wlan0mon"
        run_mock.assert_not_called()


def test_monitor_session_detects_renamed_vif_and_restores():
    calls = {"n": 0}

    def fake_ifaces(with_phy: bool = True):
        calls["n"] += 1
        if calls["n"] == 1:
            return [InterfaceInfo(name="wlan0", mode="managed")]
        return [InterfaceInfo(name="wlan0", mode="managed"), InterfaceInfo(name="phy0-mon", mode="monitor")]

    with (
        patch("jamfi.system.monitor.list_interfaces", side_effect=fake_ifaces),
        patch("jamfi.system.monitor.run_cmd", return_value=_rc([], 0)) as run_mock,
    ):
        with MonitorSession("wlan0") as mon:
            assert mon == "phy0-mon"
        cmds = [c.args[0] for c in run_mock.call_args_list]
        assert ["airmon-ng", "start", "wlan0"] in cmds
        assert ["airmon-ng", "stop", "phy0-mon"] in cmds


def test_monitor_session_detects_inplace_switch():
    calls = {"n": 0}

    def fake_ifaces(with_phy: bool = True):
        calls["n"] += 1
        mode = "managed" if calls["n"] == 1 else "monitor"
        return [InterfaceInfo(name="wlan1", mode=mode)]

    with (
        patch("jamfi.system.monitor.list_interfaces", side_effect=fake_ifaces),
        patch("jamfi.system.monitor.run_cmd", return_value=_rc([], 0)),
    ):
        session = MonitorSession("wlan1")
        assert session.start() == "wlan1"
        session.stop()
        session.stop()  # idempotent


def test_monitor_session_raises_on_failure():
    with (
        patch("jamfi.system.monitor.list_interfaces", return_value=[InterfaceInfo(name="wlan0", mode="managed")]),
        patch("jamfi.system.monitor.run_cmd", return_value=_rc([], 1, err="rfkill blocked")),
        pytest.raises(MonitorModeError, match="rfkill blocked"),
    ):
        MonitorSession("wlan0").start()


def test_monitor_session_raises_when_no_monitor_vif_appears():
    with (
        patch("jamfi.system.monitor.list_interfaces", return_value=[InterfaceInfo(name="wlan0", mode="managed")]),
        patch("jamfi.system.monitor.run_cmd", return_value=_rc([], 0)),
        pytest.raises(MonitorModeError, match="no monitor interface appeared"),
    ):
        MonitorSession("wlan0").start()


def test_set_channel_uses_iw_freq_then_fallback():
    with patch("jamfi.system.monitor.run_cmd", return_value=_rc([], 0)) as run_mock:
        set_channel("wlan0mon", 36, Band.GHZ_5)
        assert run_mock.call_args.args[0] == ["iw", "dev", "wlan0mon", "set", "freq", "5180"]

    def fail_iw(cmd, **kwargs):
        if cmd[0] == "iw":
            raise CommandError(cmd, 1, "busy")
        return _rc(cmd, 0)

    with patch("jamfi.system.monitor.run_cmd", side_effect=fail_iw) as run_mock:
        set_channel("wlan0mon", 6, Band.GHZ_2_4)
        assert run_mock.call_args_list[-1].args[0] == ["iwconfig", "wlan0mon", "channel", "6"]


def test_set_channel_both_fail_raises():
    with (
        patch("jamfi.system.monitor.run_cmd", side_effect=CommandError(["x"], 1, "fail")),
        pytest.raises(MonitorModeError),
    ):
        set_channel("wlan0mon", 6)
