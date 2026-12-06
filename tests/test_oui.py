from pathlib import Path

from jamfi.capture.oui import OUILookup, is_multicast, is_randomized, parse_oui_text

FIXTURES = Path(__file__).parent / "fixtures"


def test_builtin_vendors():
    oui = OUILookup()
    assert oui.lookup("70:a7:41:00:00:01") == "Ubiquiti"
    assert oui.lookup("24-0a-c4-00-00-01") == "Espressif"
    assert oui.lookup("00:00:00:00:00:00") is None
    assert oui.lookup("(not associated)") is None


def test_randomized_and_multicast_bits():
    assert is_randomized("DA:A1:19:00:00:01") is True
    assert is_randomized("F0:18:98:00:00:01") is False
    assert is_multicast("01:00:5E:00:00:01") is True
    assert "Randomized" in (OUILookup().lookup("DA:A1:19:00:00:01") or "")


def test_ieee_oui_and_manuf_file_parsing():
    text = (FIXTURES / "oui_sample.txt").read_text()
    db = parse_oui_text(text)
    assert db["00:11:22"] == "Acme Networks Inc"
    assert db["A8:BB:CC"] == "Contoso Wireless"
    assert db["DE:AD:BE"] == "ExampleIoT"

    oui = OUILookup.from_file(FIXTURES / "oui_sample.txt")
    assert oui.lookup("A8:BB:CC:01:02:03") == "Contoso Wireless"
    # Builtins retained too
    assert oui.lookup("24:0A:C4:00:00:01") == "Espressif"
    assert OUILookup.from_file("/nonexistent/path").lookup("24:0A:C4:00:00:01") == "Espressif"
