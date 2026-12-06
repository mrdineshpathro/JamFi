import sqlite3
from pathlib import Path

from jamfi.capture.mock import MockScanner
from jamfi.config import AppConfig
from jamfi.engine.actions import MockBackend
from jamfi.engine.session import AuditSession
from jamfi.reporting.report import build_findings, render_report
from jamfi.reporting.store import SessionStore
from jamfi.safety.policy import ScopePolicy
from jamfi.system.monitor import MonitorModeError


def _run_mock_audit(tmp_path: Path, allow_essids: list[str], allow_bssids: list[str] | None = None) -> dict:
    cfg = AppConfig()
    cfg.audit.burst_packets = 16
    cfg.audit.dwell_ms = 120
    snap = MockScanner().scan()
    pol = ScopePolicy(
        allow_essids=allow_essids,
        allow_bssids=allow_bssids or [],
        max_duration_s=12.0,
        max_packets_per_target=500,
    )
    store = SessionStore("test-audit", directory=tmp_path)
    session = AuditSession(
        cfg=cfg,
        policy=pol,
        snapshot=snap,
        adapters=["mock0mon"],
        backend=MockBackend(realtime=False),
        mock=True,
        store=store,
        verify_grace_s=0.3,
    )
    doc = session.run()
    doc["_jsonl_path"] = str(tmp_path / "test-audit.jsonl")
    return doc


def test_end_to_end_mock_audit_verdicts_and_store(tmp_path: Path):
    doc = _run_mock_audit(tmp_path, ["HomeLab-2G", "HomeLab-5G", "Office, Floor 2"])
    assert doc["status"] == "completed"
    by_bssid = {r["bssid"]: r for r in doc["results"]}

    homelab2g = by_bssid["70:A7:41:12:34:56"]
    assert homelab2g["verdict"] == "partially_protected"
    assert homelab2g["handshake_clients"] == ["F0:18:98:10:20:30"]
    assert homelab2g["mean_reconnect_s"] is not None

    homelab5g = by_bssid["70:A7:41:12:34:57"]
    assert homelab5g["verdict"] == "protected"

    office = by_bssid["5C:62:8B:AA:BB:CC"]
    assert office["verdict"] == "vulnerable"
    assert office["handshake_clients"] == ["24:0A:C4:99:88:77"]

    # JSONL + SQLite persisted
    loaded = SessionStore.load_final_summary(tmp_path / "test-audit.jsonl")
    assert loaded["session_id"] == "test-audit"
    assert len(loaded["results"]) == 3

    conn = sqlite3.connect(tmp_path / "jamfi.sqlite3")
    kinds = {row[0] for row in conn.execute("SELECT DISTINCT kind FROM events WHERE session_id='test-audit'")}
    conn.close()
    assert {"session_started", "burst", "disconnect", "reassoc", "handshake", "session_finished"} <= kinds


def test_findings_and_all_report_formats(tmp_path: Path):
    doc = _run_mock_audit(tmp_path, ["HomeLab-2G"])
    findings = build_findings(doc)
    titles = {f.title for f in findings}
    assert "Partial PMF protection (optional/transition mode)" in titles
    assert "Unencrypted open wireless network" in titles
    assert "Deprecated WEP encryption" in titles
    assert "WPS enabled" in titles

    for fmt, marker in [
        ("json", '"findings"'),
        ("csv", "BSSID,ESSID"),
        ("markdown", "# JamFi 2.0.0"),
        ("html", "<!DOCTYPE html>"),
    ]:
        out = render_report(doc, fmt)
        assert marker in out
        assert "HomeLab-2G" in out


def test_html_report_escapes_malicious_essid_xss(tmp_path: Path):
    doc = _run_mock_audit(tmp_path, ["HomeLab-2G"])
    doc["snapshot"]["aps"][0]["display_essid"] = "<script>alert(1)</script>"
    html_out = render_report(doc, "html")
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out


def test_embedded_mock_fixture_works_without_repo_tests_dir():
    from unittest.mock import patch

    with patch("jamfi.capture.mock.default_fixture_path", return_value=None):
        snap = MockScanner().scan()
    assert len(snap.aps) == 9
    assert snap.aps["9C:99:A0:66:77:88"].band.value == "6"
    assert snap.aps["5C:62:8B:AA:BB:CC"].essid == "Office, Floor 2"


def test_session_without_allowlist_sends_nothing(tmp_path: Path):
    cfg = AppConfig()
    backend = MockBackend(realtime=False)
    session = AuditSession(
        cfg=cfg,
        policy=ScopePolicy(),
        snapshot=MockScanner().scan(),
        adapters=["mock0mon"],
        backend=backend,
        mock=True,
        store=SessionStore("no-scope", directory=tmp_path),
    )
    doc = session.run()
    assert doc["status"] == "error"
    assert backend.history == []
    assert doc["total_packets_sent"] == 0


def test_hard_denylist_blocks_target(tmp_path: Path):
    cfg = AppConfig()
    backend = MockBackend(realtime=False)
    pol = ScopePolicy(allow_essids=["HomeLab-*"], deny_bssids=["70:A7:41:12:34:56"])
    session = AuditSession(
        cfg=cfg,
        policy=pol,
        snapshot=MockScanner().scan(),
        adapters=["mock0mon"],
        backend=backend,
        mock=True,
        verify_grace_s=0.2,
    )
    doc = session.run()
    assert {r["bssid"] for r in doc["results"]} == {"70:A7:41:12:34:57", "9C:99:A0:66:77:88"}
    assert all(b.bssid != "70:A7:41:12:34:56" for b in backend.history)


def test_channel_setter_failure_backoff_and_recovery():
    cfg = AppConfig()
    cfg.audit.max_duration = 0.3
    calls = {"n": 0}

    def flaky_setter(iface: str, ch: int, band: object) -> None:
        calls["n"] += 1
        raise MonitorModeError("simulated channel set failure")

    snap = MockScanner().scan()
    snap.aps = {"70:A7:41:12:34:57": snap.aps["70:A7:41:12:34:57"]}
    session = AuditSession(
        cfg=cfg,
        policy=ScopePolicy(allow_bssids=["70:A7:41:12:34:57"], max_duration_s=0.3),
        snapshot=snap,
        adapters=["wlan0mon"],
        backend=MockBackend(realtime=False),
        channel_setter=flaky_setter,
        verify_grace_s=0.1,
    )
    from unittest.mock import patch

    with patch("jamfi.engine.session.MonitorSession") as ms:
        ms.return_value.__enter__.return_value = "wlan0mon"
        ms.return_value.__exit__.return_value = None
        doc = session.run()
    assert calls["n"] >= 1
    assert doc["scheduler"]["adapters"][0]["channel_errors"] >= 1
