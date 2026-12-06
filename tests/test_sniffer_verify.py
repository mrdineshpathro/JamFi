import struct

from scapy.compat import raw
from scapy.layers.dot11 import Dot11, Dot11Beacon, Dot11Elt, Dot11ReassoReq, RadioTap
from scapy.layers.eap import EAPOL
from scapy.layers.l2 import LLC, SNAP

from jamfi.capture.models import AccessPoint, PMFMode, SecurityProfile, SecurityType
from jamfi.capture.sniffer import LiveObserver, classify_eapol_key_info, parse_eapol_key_descriptor
from jamfi.engine.actions import AireplayBackend, ScapyBackend
from jamfi.engine.scheduler import TargetSpec
from jamfi.engine.verify import ResilienceVerdict, TargetVerification
from tests.test_rsn_pmf import build_rsn_ie

BSSID = "70:A7:41:12:34:56"
CLIENT = "F0:18:98:10:20:30"


def make_beacon(caps: int = 0x0040, akms: list[int] = None) -> object:
    if akms is None:
        akms = [2]
    rsn = build_rsn_ie(akms=akms, caps=caps)
    pkt = (
        RadioTap(dBm_AntSignal=-45)
        / Dot11(type=0, subtype=8, addr1="ff:ff:ff:ff:ff:ff", addr2=BSSID, addr3=BSSID)
        / Dot11Beacon(cap="ESS+privacy")
        / Dot11Elt(ID=0, info=b"HomeLab-2G")
        / Dot11Elt(ID=3, info=bytes([6]))
    )
    # Append RSN IE bytes directly at the end of the packet
    from scapy.packet import Raw

    return pkt / Raw(load=rsn)


def make_eapol(msg: int, replay: int) -> object:
    key_info_map = {
        1: 0x0008 | 0x0080 | 0x0002,  # pairwise + ACK + version 2
        2: 0x0008 | 0x0100 | 0x0002,  # pairwise + MIC + version 2
        3: 0x0008 | 0x0080 | 0x0100 | 0x0200 | 0x0040 | 0x0002,  # ACK + MIC + Secure + Install
        4: 0x0008 | 0x0100 | 0x0200 | 0x0002,  # MIC + Secure
    }
    body = struct.pack("!BHHQ", 2, key_info_map[msg], 16, replay) + b"\x00" * 82
    src, dst = (BSSID, CLIENT) if msg in {1, 3} else (CLIENT, BSSID)
    return (
        RadioTap()
        / Dot11(type=2, subtype=0, FCfield=1 if msg in {2, 4} else 2, addr1=dst, addr2=src, addr3=BSSID)
        / LLC(dsap=0xAA, ssap=0xAA, ctrl=3)
        / SNAP(OUI=0, code=0x888E)
        / EAPOL(version=1, type=3, len=len(body))
        / body
    )


def test_classify_eapol_key_info_bits():
    assert classify_eapol_key_info(0x008A) == 1
    assert classify_eapol_key_info(0x010A) == 2
    assert classify_eapol_key_info(0x03CA) == 3
    assert classify_eapol_key_info(0x030A) == 4
    assert classify_eapol_key_info(0x000A) is None  # neither ACK nor MIC


def test_parse_eapol_key_descriptor():
    for m in (1, 2, 3, 4):
        pkt = make_eapol(m, replay=42)
        desc = raw(pkt[EAPOL].payload)
        assert parse_eapol_key_descriptor(desc) == (m, 42)
    # Group key (pairwise bit unset) must be ignored
    group = struct.pack("!BHHQ", 2, 0x0082, 16, 1) + b"\x00" * 20
    assert parse_eapol_key_descriptor(group) is None


def test_observer_extracts_beacon_pmf_and_updates_snapshot():
    obs = LiveObserver("mock0mon")
    # Round-trip through raw wire bytes to exercise Scapy's real dissector too
    wire_pkt = RadioTap(raw(make_beacon(caps=0x00C0, akms=[8])))
    obs.handle_packet(wire_pkt, ts=1000.0)
    from jamfi.capture.models import ScanSnapshot

    snap = ScanSnapshot(interface="mock0mon")
    assert obs.apply_to_snapshot(snap) == 1
    ap = snap.aps[BSSID]
    assert ap.essid == "HomeLab-2G"
    assert ap.channel == 6
    assert ap.security.pmf == PMFMode.REQUIRED
    assert ap.security.security == SecurityType.WPA3
    assert ap.security.authoritative_pmf is True


def test_observer_detects_channel_change_and_handshake():
    obs = LiveObserver("mock0mon")
    obs.handle_packet(make_beacon(), ts=1000.0)
    while not obs.events.empty():
        obs.events.get_nowait()

    moved = make_beacon()
    # Change DSSS channel element to 11
    from scapy.layers.dot11 import Dot11Elt

    moved[Dot11Elt].payload.info = bytes([11])
    obs.handle_packet(moved, ts=1001.0)
    kinds = [obs.events.get_nowait().kind for _ in range(obs.events.qsize())]
    assert "channel_change" in kinds

    obs.handle_packet(make_eapol(1, 1), ts=1002.0)
    obs.handle_packet(make_eapol(2, 1), ts=1002.05)
    assert obs.handshakes[(CLIENT, BSSID)].complete is True
    assert obs.handshakes[(CLIENT, BSSID)].label == "M1+M2"


def test_observer_reassociation_client_pmf():
    obs = LiveObserver("mock0mon")
    rsn = build_rsn_ie(caps=0x0040)
    from scapy.packet import Raw

    pkt = (
        RadioTap()
        / Dot11(type=0, subtype=2, addr1=BSSID, addr2=CLIENT, addr3=BSSID)
        / Dot11ReassoReq(cap="ESS")
        / Raw(load=bytes([0, 4]) + b"Home" + rsn)
    )
    obs.handle_packet(pkt, ts=100.0)
    ev = obs.events.get_nowait()
    assert ev.kind == "reassoc"
    assert ev.client_mac == CLIENT
    assert ev.detail["client_pmf"] is True


def test_verification_latency_and_verdicts():
    ap = AccessPoint(
        bssid=BSSID,
        client_macs=[CLIENT, "DA:A1:19:AA:BB:01"],
        security=SecurityProfile(security=SecurityType.WPA2, pmf=PMFMode.CAPABLE),
    )
    tv = TargetVerification(bssid=BSSID)
    tv.record_burst(32, ts=10.0)
    tv.record_disconnect(CLIENT, ts=10.2)
    tv.record_reconnect(CLIENT, ts=11.5)
    tv.record_handshake(CLIENT)
    assert tv.latencies_s == [1.3]
    assert tv.mean_reconnect_s == 1.3
    assert tv.classify(ap) == ResilienceVerdict.PARTIALLY_PROTECTED

    # If all clients reconnected -> vulnerable even if PMF capable
    tv.record_reconnect("DA:A1:19:AA:BB:01", ts=12.0)
    assert tv.classify(ap) == ResilienceVerdict.VULNERABLE

    wpa3 = AccessPoint(
        bssid=BSSID, client_macs=[CLIENT], security=SecurityProfile(security=SecurityType.WPA3, pmf=PMFMode.REQUIRED)
    )
    tv2 = TargetVerification(bssid=BSSID)
    tv2.record_burst(64, ts=1.0)
    assert tv2.classify(wpa3) == ResilienceVerdict.PROTECTED

    empty_ap = AccessPoint(
        bssid=BSSID, client_macs=[], security=SecurityProfile(security=SecurityType.WPA2, pmf=PMFMode.DISABLED)
    )
    tv3 = TargetVerification(bssid=BSSID)
    tv3.record_burst(64, ts=1.0)
    assert tv3.classify(empty_ap) == ResilienceVerdict.INCONCLUSIVE

    open_ap = AccessPoint(bssid=BSSID, security=SecurityProfile(security=SecurityType.OPEN))
    assert TargetVerification(bssid=BSSID).classify(open_ap) == ResilienceVerdict.NOT_APPLICABLE


def test_scapy_frame_construction():
    spec = TargetSpec(bssid=BSSID, channel=6, client_mac=CLIENT)
    frames = ScapyBackend.build_frames(spec, frame_type="deauth", reason_code=7, bidirectional=True)
    assert len(frames) == 2
    assert frames[0][Dot11].addr1 == CLIENT and frames[0][Dot11].subtype == 12
    assert frames[1][Dot11].addr1 == BSSID and frames[1][Dot11].addr2 == CLIENT

    bcast = ScapyBackend.build_frames(TargetSpec(bssid=BSSID, channel=6), frame_type="disassoc", bidirectional=True)
    assert len(bcast) == 1
    assert bcast[0][Dot11].addr1 == "ff:ff:ff:ff:ff:ff"
    assert bcast[0][Dot11].subtype == 10


def test_aireplay_command_construction():
    be = AireplayBackend()
    cmd = be.build_command("wlan0mon", TargetSpec(bssid=BSSID, channel=6, client_mac=CLIENT), 32, "deauth")
    assert cmd == ["aireplay-ng", "--deauth", "32", "-a", BSSID, "-c", CLIENT, "wlan0mon"]
    cmd2 = be.build_command("wlan0mon", TargetSpec(bssid=BSSID, channel=6), 16, "disassoc")
    assert cmd2 == ["aireplay-ng", "--disassoc", "16", "-a", BSSID, "wlan0mon"]
