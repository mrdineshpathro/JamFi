"""Pure-Python 802.11 RSN/WPA/WPS Information Element & PMF (802.11w) capability parser.

Works directly on raw IE bytes (from Scapy beacons/probe-responses or pcap fixtures),
and also provides a fallback profiler for airodump-ng CSV / netxml privacy strings.
"""

from __future__ import annotations

import struct
from collections.abc import Iterator

from jamfi.capture.models import PMFMode, SecurityProfile, SecurityType

IEEE80211_OUI = b"\x00\x0f\xac"
MICROSOFT_OUI = b"\x00\x50\xf2"

CIPHER_NAMES: dict[int, str] = {
    0: "NONE",
    1: "WEP40",
    2: "TKIP",
    3: "WRAP",
    4: "CCMP",
    5: "WEP104",
    6: "BIP-CMAC-128",
    8: "GCMP",
    9: "GCMP-256",
    10: "CCMP-256",
    11: "BIP-GMAC-128",
    12: "BIP-GMAC-256",
    13: "BIP-CMAC-256",
}

AKM_NAMES: dict[int, str] = {
    1: "802.1X",
    2: "PSK",
    3: "FT-802.1X",
    4: "FT-PSK",
    5: "802.1X-SHA256",
    6: "PSK-SHA256",
    8: "SAE",
    9: "FT-SAE",
    11: "SUITE-B",
    12: "SUITE-B-192",
    13: "FT-802.1X-SHA384",
    14: "FILS-SHA256",
    15: "FILS-SHA384",
    16: "FT-FILS-SHA256",
    17: "FT-FILS-SHA384",
    18: "OWE",
    24: "SAE-EXT-KEY",
}

WPA3_AKMS = {"SAE", "FT-SAE", "SUITE-B-192", "SAE-EXT-KEY"}
WPA2_AKMS = {
    "802.1X",
    "PSK",
    "FT-802.1X",
    "FT-PSK",
    "802.1X-SHA256",
    "PSK-SHA256",
    "SUITE-B",
    "FILS-SHA256",
    "FILS-SHA384",
}

MFPC_BIT = 0x0040  # RSN Capabilities bit 6: Management Frame Protection Capable
MFPR_BIT = 0x0080  # RSN Capabilities bit 7: Management Frame Protection Required


def iter_ies(raw: bytes) -> Iterator[tuple[int, bytes]]:
    """Yield (tag_id, value) for each 802.11 Information Element in `raw`."""
    idx = 0
    total = len(raw)
    while idx + 2 <= total:
        tag_id = raw[idx]
        length = raw[idx + 1]
        start = idx + 2
        end = start + length
        if end > total:
            break
        yield tag_id, raw[start:end]
        idx = end


def _parse_suite_list(buf: bytes, offset: int, names: dict[int, str]) -> tuple[list[str], int]:
    if offset + 2 > len(buf):
        return [], offset
    (count,) = struct.unpack_from("<H", buf, offset)
    offset += 2
    result: list[str] = []
    for _ in range(count):
        if offset + 4 > len(buf):
            break
        oui = buf[offset : offset + 3]
        stype = buf[offset + 3]
        if oui in (IEEE80211_OUI, MICROSOFT_OUI):
            result.append(names.get(stype, f"UNKNOWN-{stype}"))
        else:
            result.append(f"{oui.hex()}:{stype}")
        offset += 4
    return result, offset


def classify_security(akms: list[str], has_rsn: bool, has_wpa1: bool, privacy_bit: bool) -> SecurityType:
    aset = set(akms)
    if "OWE" in aset:
        return SecurityType.OWE
    if aset & WPA3_AKMS:
        return SecurityType.WPA2_WPA3 if aset & WPA2_AKMS else SecurityType.WPA3
    if has_rsn:
        return SecurityType.WPA2
    if has_wpa1:
        return SecurityType.WPA
    return SecurityType.WEP if privacy_bit else SecurityType.OPEN


def parse_ies(raw: bytes, privacy_bit: bool = True) -> SecurityProfile:
    """Parse tagged 802.11 IEs into an authoritative SecurityProfile (incl. 802.11w PMF)."""
    rsn_ciphers: list[str] = []
    rsn_akms: list[str] = []
    rsn_caps: int | None = None
    has_rsn = False
    has_wpa1 = False
    wpa1_ciphers: list[str] = []
    wpa1_akms: list[str] = []
    wps = False

    for tag_id, val in iter_ies(raw):
        if tag_id == 48 and len(val) >= 2:  # RSN IE
            has_rsn = True
            offset = 2  # version
            if offset + 4 <= len(val):
                gtype = val[offset + 3]
                group = CIPHER_NAMES.get(gtype, f"UNKNOWN-{gtype}")
                if group not in {"NONE", "UNKNOWN-0"}:
                    rsn_ciphers.append(group)
                offset += 4
            pairwise, offset = _parse_suite_list(val, offset, CIPHER_NAMES)
            rsn_ciphers.extend(pairwise)
            akms, offset = _parse_suite_list(val, offset, AKM_NAMES)
            rsn_akms.extend(akms)
            if offset + 2 <= len(val):
                (rsn_caps,) = struct.unpack_from("<H", val, offset)
        elif tag_id == 221 and len(val) >= 4 and val[:3] == MICROSOFT_OUI:
            wtype = val[3]
            if wtype == 0x04:
                wps = True
            elif wtype == 0x01 and len(val) >= 6:  # WPA1 IE
                has_wpa1 = True
                offset = 6
                if offset + 4 <= len(val):
                    group = CIPHER_NAMES.get(val[offset + 3], "TKIP")
                    wpa1_ciphers.append(group)
                    offset += 4
                pairwise, offset = _parse_suite_list(val, offset, CIPHER_NAMES)
                wpa1_ciphers.extend(pairwise)
                akms, _ = _parse_suite_list(val, offset, {1: "802.1X", 2: "PSK"})
                wpa1_akms.extend(akms)

    akms = list(dict.fromkeys(rsn_akms + wpa1_akms))
    ciphers = list(dict.fromkeys(rsn_ciphers + wpa1_ciphers))
    security = classify_security(akms, has_rsn, has_wpa1, privacy_bit)

    authoritative = False
    if rsn_caps is not None:
        authoritative = True
        if rsn_caps & MFPR_BIT:
            pmf = PMFMode.REQUIRED
        elif rsn_caps & MFPC_BIT:
            pmf = PMFMode.CAPABLE
        else:
            pmf = PMFMode.DISABLED
    elif security in {SecurityType.WPA3, SecurityType.OWE}:
        # WPA3-SAE and OWE mandate 802.11w PMF by specification.
        pmf = PMFMode.REQUIRED
        authoritative = True
    elif security in {SecurityType.OPEN, SecurityType.WEP, SecurityType.WPA}:
        pmf = PMFMode.DISABLED
    else:
        pmf = PMFMode.UNKNOWN

    return SecurityProfile(
        security=security,
        ciphers=ciphers,
        akms=akms,
        pmf=pmf,
        wps=wps,
        authoritative_pmf=authoritative,
    )


def parse_rsn_hex(hex_str: str, privacy_bit: bool = True) -> SecurityProfile:
    """Convenience helper: parse tagged IEs from a hex string."""
    cleaned = "".join(hex_str.split()).replace(":", "")
    return parse_ies(bytes.fromhex(cleaned), privacy_bit=privacy_bit)


def profile_from_privacy(privacy: str, cipher: str = "", auth: str = "") -> SecurityProfile:
    """Build a SecurityProfile from airodump-ng CSV columns (Privacy, Cipher, Authentication).

    Note: airodump CSV does not expose RSN capability bits, so PMF for WPA2 is UNKNOWN
    until enriched by netxml or live Scapy IE inspection.
    """
    priv = (privacy or "").strip().upper()
    raw_ciphers = (cipher or "").upper().split()
    ciphers = ["CCMP" if c in {"CCM", "AES-CCM", "AES"} else c for c in raw_ciphers if c]
    raw_akms = (auth or "").upper().split()
    akms = ["802.1X" if a in {"MGT", "SKA"} else a for a in raw_akms]

    if priv in {"OPN", "OPEN", ""}:
        sec = SecurityType.OPEN
    elif "OWE" in priv or "OWE" in akms:
        sec = SecurityType.OWE
    elif "WPA3" in priv or bool(set(akms) & WPA3_AKMS):
        sec = SecurityType.WPA2_WPA3 if ("WPA2" in priv or "PSK" in akms or "802.1X" in akms) else SecurityType.WPA3
    elif "WPA2" in priv:
        sec = SecurityType.WPA2
    elif "WPA" in priv:
        sec = SecurityType.WPA
    elif "WEP" in priv:
        sec = SecurityType.WEP
    else:
        sec = SecurityType.UNKNOWN

    if sec in {SecurityType.WPA3, SecurityType.OWE}:
        pmf = PMFMode.REQUIRED
    elif sec in {SecurityType.OPEN, SecurityType.WEP, SecurityType.WPA}:
        pmf = PMFMode.DISABLED
    else:
        pmf = PMFMode.UNKNOWN

    return SecurityProfile(
        security=sec,
        ciphers=list(dict.fromkeys(ciphers)),
        akms=list(dict.fromkeys(akms)),
        pmf=pmf,
        wps=False,
        raw_privacy=priv,
        authoritative_pmf=False,
    )
