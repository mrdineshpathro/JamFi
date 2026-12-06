from pathlib import Path

from jamfi.capture.airodump import load_scan_files, parse_airodump_csv, resolve_band_arg
from jamfi.capture.models import Band, PMFMode, SecurityType

FIXTURES = Path(__file__).parent / "fixtures"


def test_resolve_band_arg():
    assert resolve_band_arg("2.4") == "bg"
    assert resolve_band_arg("5") == "a"
    assert resolve_band_arg("all") == "abg"
    assert resolve_band_arg("6") == "abg"
    assert resolve_band_arg({Band.GHZ_2_4, Band.GHZ_5}) == "abg"
    assert resolve_band_arg({Band.GHZ_5}) == "a"


def test_csv_parses_aps_not_just_stations():
    snap = parse_airodump_csv((FIXTURES / "scan_mixed-01.csv").read_text(), interface="wlan0mon")
    assert len(snap.aps) == 9
    assert len(snap.clients) == 5
    ap = snap.aps["70:A7:41:12:34:56"]
    assert ap.essid == "HomeLab-2G"
    assert ap.channel == 6
    assert ap.band == Band.GHZ_2_4
    assert ap.power_dbm == -42
    assert ap.security.security == SecurityType.WPA2
    assert ap.vendor == "Ubiquiti"
    assert set(ap.client_macs) == {"F0:18:98:10:20:30", "DA:A1:19:AA:BB:01"}


def test_csv_handles_commas_hidden_and_unknown_channel():
    snap = parse_airodump_csv((FIXTURES / "scan_mixed-01.csv").read_text())
    office = snap.aps["5C:62:8B:AA:BB:CC"]
    assert office.essid == "Office, Floor 2"
    assert office.security.security == SecurityType.WPA2_WPA3

    hidden = snap.aps["24:5A:4C:00:11:22"]
    assert hidden.hidden is True
    assert hidden.essid == ""
    assert hidden.display_essid == "<hidden>"
    assert hidden.security.has_legacy is True  # TKIP

    unknown = snap.aps["02:11:22:33:44:55"]
    assert unknown.channel is None
    assert unknown.band == Band.UNKNOWN
    assert unknown.power_dbm is None


def test_csv_client_associations_and_probes():
    snap = parse_airodump_csv((FIXTURES / "scan_mixed-01.csv").read_text())
    iot = snap.clients["24:0A:C4:99:88:77"]
    assert iot.bssid == "5C:62:8B:AA:BB:CC"
    assert iot.vendor == "Espressif"
    assert iot.probed_essids == ["Office", "Floor 2"] or "Office" in iot.probed_essids

    rand = snap.clients["DA:A1:19:AA:BB:01"]
    assert rand.randomized_mac is True
    assert "Randomized" in (rand.vendor or "")

    unassoc = snap.clients["8C:F5:A3:11:22:33"]
    assert unassoc.bssid is None
    assert unassoc.probed_essids == ["HomeLab-5G", "Cafe_Guest"]


def test_netxml_enrichment_disambiguates_6ghz_and_pmf():
    snap = load_scan_files(FIXTURES / "scan_mixed-01.csv")
    ap6 = snap.aps["9C:99:A0:66:77:88"]
    assert ap6.channel == 37
    assert ap6.band == Band.GHZ_6  # 6135 MHz, not 5 GHz despite ch 37
    assert ap6.security.pmf == PMFMode.REQUIRED

    ap24 = snap.aps["70:A7:41:12:34:56"]
    assert ap24.security.pmf == PMFMode.CAPABLE
    assert ap24.vendor == "Ubiquiti Inc"

    office = snap.aps["5C:62:8B:AA:BB:CC"]
    assert office.security.wps is True

    owe = snap.aps["24:DE:C6:77:88:99"]
    assert owe.security.security == SecurityType.OWE
    assert owe.security.deauth_effective_expected is False


def test_snapshot_merge_preserves_history():
    s1 = load_scan_files(FIXTURES / "scan_mixed-01.csv")
    s2 = parse_airodump_csv((FIXTURES / "scan_mixed-01.csv").read_text())
    s2.aps["70:A7:41:12:34:56"].power_dbm = -40
    s2.aps["70:A7:41:12:34:56"].record_signal()
    merged = s1.merge(s2)
    ap = merged.aps["70:A7:41:12:34:56"]
    assert ap.power_dbm == -40
    assert len(ap.signal_history) == 2
    assert ap.signal_history == [-42, -40]
    # Authoritative netxml PMF preserved across CSV-only refresh
    assert ap.security.pmf == PMFMode.CAPABLE


def test_snapshot_json_roundtrip():
    snap = load_scan_files(FIXTURES / "scan_mixed-01.csv")
    restored = snap.from_dict(snap.to_dict())
    assert len(restored.aps) == len(snap.aps)
    assert restored.aps["70:A7:41:12:34:56"].client_macs == snap.aps["70:A7:41:12:34:56"].client_macs
    assert restored.aps["5C:62:8B:AA:BB:CC"].security.pmf == snap.aps["5C:62:8B:AA:BB:CC"].security.pmf
