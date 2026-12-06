import struct

from jamfi.capture.models import PMFMode, SecurityType
from jamfi.capture.rsn import parse_ies, parse_rsn_hex, profile_from_privacy


def _suite(oui: bytes, stype: int) -> bytes:
    return oui + bytes([stype])


def build_rsn_ie(
    pairwise: list[int] = None,
    group: int = 4,
    akms: list[int] = None,
    caps: int | None = None,
) -> bytes:
    if akms is None:
        akms = [2]
    if pairwise is None:
        pairwise = [4]
    oui = b"\x00\x0f\xac"
    body = struct.pack("<H", 1) + _suite(oui, group)
    body += struct.pack("<H", len(pairwise)) + b"".join(_suite(oui, p) for p in pairwise)
    body += struct.pack("<H", len(akms)) + b"".join(_suite(oui, a) for a in akms)
    if caps is not None:
        body += struct.pack("<H", caps)
    return bytes([48, len(body)]) + body


def test_rsn_wpa2_pmf_disabled_capable_required():
    assert parse_ies(build_rsn_ie(caps=0x0000)).pmf == PMFMode.DISABLED
    capable = parse_ies(build_rsn_ie(caps=0x004C))
    assert capable.pmf == PMFMode.CAPABLE
    assert capable.authoritative_pmf is True
    req = parse_ies(build_rsn_ie(caps=0x00C0))
    assert req.pmf == PMFMode.REQUIRED
    assert req.deauth_effective_expected is False


def test_rsn_wpa3_sae_and_transition_mode():
    wpa3 = parse_ies(build_rsn_ie(akms=[8], caps=0x00C0))
    assert wpa3.security == SecurityType.WPA3
    assert "SAE" in wpa3.akms
    assert wpa3.pmf == PMFMode.REQUIRED

    trans = parse_ies(build_rsn_ie(akms=[2, 8], caps=0x0040))
    assert trans.security == SecurityType.WPA2_WPA3
    assert trans.pmf == PMFMode.CAPABLE


def test_rsn_owe_and_tkip():
    owe = parse_ies(build_rsn_ie(akms=[18], caps=0x00C0))
    assert owe.security == SecurityType.OWE
    assert owe.pmf == PMFMode.REQUIRED

    tkip = parse_ies(build_rsn_ie(pairwise=[2, 4], group=2, caps=0))
    assert "TKIP" in tkip.ciphers and "CCMP" in tkip.ciphers
    assert tkip.has_legacy is True


def test_wps_vendor_ie_detected():
    wps_ie = bytes([221, 4, 0x00, 0x50, 0xF2, 0x04])
    prof = parse_ies(build_rsn_ie(caps=0) + wps_ie)
    assert prof.wps is True


def test_truncated_ie_does_not_crash():
    prof = parse_ies(b"\x30\x10\x01\x00\x00")
    assert isinstance(prof.security, SecurityType)
    assert list(parse_rsn_hex("30100100 00").ciphers) == []


def test_open_beacon_without_rsn():
    prof = parse_ies(bytes([0, 4]) + b"Open", privacy_bit=False)
    assert prof.security == SecurityType.OPEN
    assert prof.pmf == PMFMode.DISABLED
    assert prof.deauth_effective_expected is False


def test_profile_from_privacy_strings():
    assert profile_from_privacy("OPN").security == SecurityType.OPEN
    assert profile_from_privacy("WEP", "WEP").security == SecurityType.WEP
    w2 = profile_from_privacy("WPA2", "CCMP", "PSK")
    assert w2.security == SecurityType.WPA2
    assert w2.ciphers == ["CCMP"]  # regression: must NOT become CCMPP
    assert profile_from_privacy("WPA2", "TKIP CCMP", "PSK").ciphers == ["TKIP", "CCMP"]
    assert profile_from_privacy("WPA2", "AES-CCM", "PSK").ciphers == ["CCMP"]
    assert w2.pmf == PMFMode.UNKNOWN
    w3 = profile_from_privacy("WPA3", "CCMP", "SAE")
    assert w3.security == SecurityType.WPA3
    assert w3.pmf == PMFMode.REQUIRED
