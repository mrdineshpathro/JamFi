import pytest

from jamfi.capture.models import Band
from jamfi.engine.scheduler import ChannelScheduler, TargetSpec
from jamfi.engine.session import assign_targets_to_adapters


def _spec(bssid: str, ch: int, band: Band = Band.GHZ_2_4, clients: int = 0, data: int = 0) -> TargetSpec:
    return TargetSpec(bssid=bssid, channel=ch, band=band, client_count=clients, data_packets=data)


def test_scheduler_groups_by_channel_and_sets_changed_flag():
    specs = [_spec("AA:BB:CC:00:00:01", 1), _spec("AA:BB:CC:00:00:02", 1), _spec("AA:BB:CC:00:00:03", 6)]
    sched = ChannelScheduler({"wlan0mon": specs}, base_dwell_ms=200, min_dwell_ms=100, max_dwell_ms=500)

    s1 = sched.tick(now=0.0)
    assert len(s1) == 1
    assert s1[0].channel == 1
    assert len(s1[0].targets) == 2
    assert s1[0].channel_changed is True

    # Not due yet before dwell expires
    assert sched.tick(now=0.05) == []
    s2 = sched.tick(now=0.25)
    assert s2[0].channel == 6
    assert s2[0].channel_changed is True
    s3 = sched.tick(now=0.55)
    assert s3[0].channel == 1
    assert s3[0].channel_changed is True


def test_single_channel_never_re_sets_channel():
    sched = ChannelScheduler({"wlan0mon": [_spec("AA:BB:CC:00:00:01", 11)]}, base_dwell_ms=100, min_dwell_ms=50)
    first = sched.tick(now=0.0)[0]
    second = sched.tick(now=1.0)[0]
    assert first.channel_changed is True
    assert second.channel_changed is False
    assert sched.stats["wlan0mon"].hops == 1


def test_activity_weighting_gives_busier_channel_longer_dwell():
    idle = _spec("AA:BB:CC:00:00:01", 1, clients=0, data=0)
    busy = _spec("AA:BB:CC:00:00:02", 6, clients=12, data=50_000)
    sched = ChannelScheduler({"wlan0mon": [idle, busy]}, base_dwell_ms=200, max_dwell_ms=2000)
    groups = sched.group_targets([idle, busy])
    assert sched.dwell_for(groups[1]) > sched.dwell_for(groups[0])


def test_unknown_channel_targets_excluded():
    sched = ChannelScheduler({"wlan0mon": [TargetSpec(bssid="AA:BB:CC:00:00:09", channel=None)]})
    assert sched.tick(now=0.0) == []
    assert sched.active_channel_count() == 0


def test_multi_adapter_independent_scheduling():
    s24 = _spec("AA:BB:CC:00:00:01", 6, Band.GHZ_2_4, clients=4, data=500)
    s5 = _spec("AA:BB:CC:00:00:02", 36, Band.GHZ_5, clients=2, data=200)
    s6 = _spec("AA:BB:CC:00:00:03", 149, Band.GHZ_5)
    assignment2 = assign_targets_to_adapters([s24, s5], ["wlan0mon", "wlan1mon"])
    # Two bands on two adapters -> each adapter locks onto one channel, zero hopping
    assert all(len(ChannelScheduler.group_targets(v)) == 1 for v in assignment2.values())

    assignment = assign_targets_to_adapters([s24, s5, s6], ["wlan0mon", "wlan1mon"])
    loads = sorted(len(ChannelScheduler.group_targets(v)) for v in assignment.values())
    assert loads == [1, 2]  # balanced; adapter with one channel keeps its band separate

    sched = ChannelScheduler(assignment, base_dwell_ms=150)
    steps = sched.tick(now=0.0)
    assert len(steps) == 2
    assert {s.adapter for s in steps} == {"wlan0mon", "wlan1mon"}


def test_channel_never_split_across_adapters():
    specs = [_spec(f"AA:BB:CC:00:00:0{i}", 6) for i in range(4)] + [_spec("AA:BB:CC:00:00:10", 1)]
    assignment = assign_targets_to_adapters(specs, ["a", "b", "c"])
    ch6_counts = [sum(1 for t in v if t.channel == 6) for v in assignment.values()]
    assert sorted(ch6_counts) == [0, 0, 4]


def test_channel_errors_degrade_and_recover():
    sched = ChannelScheduler({"wlan0mon": [_spec("AA:BB:CC:00:00:01", 1)]})
    for _ in range(5):
        sched.mark_channel_error("wlan0mon", "No such device")
    assert sched.stats["wlan0mon"].degraded is True
    assert sched.tick(now=1e9) == []
    sched.recover_adapter("wlan0mon")
    assert sched.stats["wlan0mon"].degraded is False
    assert len(sched.tick(now=1e9)) == 1


def test_empty_adapters_rejected():
    with pytest.raises(ValueError):
        ChannelScheduler({})
