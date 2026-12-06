import time

import pytest
from fastapi.testclient import TestClient

from jamfi.config import AppConfig
from jamfi.web.app import create_app


@pytest.fixture()
def anon_mock_client(tmp_path):
    cfg = AppConfig(session_dir=str(tmp_path / "sessions"))
    app = create_app(cfg, mock=True, allow_anonymous_mock=True)
    with TestClient(app) as client:
        yield client


def test_static_and_health(anon_mock_client: TestClient):
    assert anon_mock_client.get("/").status_code == 200
    assert "JamFi" in anon_mock_client.get("/").text
    assert anon_mock_client.get("/static/app.js").status_code == 200
    assert anon_mock_client.get("/static/styles.css").status_code == 200
    health = anon_mock_client.get("/api/health").json()
    assert health["mock"] is True
    assert health["auth_required"] is False


def test_token_auth_enforced(tmp_path):
    cfg = AppConfig(session_dir=str(tmp_path / "sessions"))
    app = create_app(cfg, mock=True, token="top-secret-token")
    with TestClient(app) as client:
        assert client.get("/api/health").json()["auth_required"] is True
        assert client.get("/api/snapshot").status_code == 401
        assert client.get("/api/snapshot", headers={"X-JamFi-Token": "wrong"}).status_code == 401
        r = client.get("/api/snapshot", headers={"X-JamFi-Token": "top-secret-token"})
        assert r.status_code == 200
        r2 = client.get("/api/snapshot", headers={"Authorization": "Bearer top-secret-token"})
        assert r2.status_code == 200
        assert len(r2.json()["aps"]) == 9
        with client.websocket_connect("/ws?token=top-secret-token") as ws:
            hello = ws.receive_json()
            assert hello["type"] == "hello"
            assert len(hello["data"]["snapshot"]["aps"]) == 9


def test_anonymous_flag_ignored_for_live_mode(tmp_path):
    cfg = AppConfig(session_dir=str(tmp_path / "sessions"))
    app = create_app(cfg, mock=False, token="live-tok", allow_anonymous_mock=True)
    with TestClient(app) as client:
        assert client.get("/api/health").json()["auth_required"] is True
        assert client.get("/api/snapshot").status_code == 401


def test_audit_requires_authorize_phrase_and_scope(anon_mock_client: TestClient):
    base = {
        "allow_bssids": ["70:A7:41:12:34:56"],
        "confirm_authorization": True,
        "confirmation_text": "WRONG",
    }
    assert anon_mock_client.post("/api/audit/start", json=base).status_code == 400

    no_scope = {
        "allow_bssids": [],
        "allow_essids": [],
        "confirm_authorization": True,
        "confirmation_text": "AUTHORIZE",
    }
    r = anon_mock_client.post("/api/audit/start", json=no_scope)
    assert r.status_code == 400


def test_full_web_audit_and_report_downloads(anon_mock_client: TestClient):
    r = anon_mock_client.post(
        "/api/audit/start",
        json={
            "allow_bssids": ["70:A7:41:12:34:56", "5C:62:8B:AA:BB:CC"],
            "duration_s": 10,
            "max_packets": 300,
            "confirm_authorization": True,
            "confirmation_text": "AUTHORIZE",
        },
    )
    assert r.status_code == 200, r.text
    sid = r.json()["session_id"]

    # Second concurrent start rejected while running
    dup = anon_mock_client.post(
        "/api/audit/start",
        json={
            "allow_bssids": ["70:A7:41:12:34:56"],
            "confirm_authorization": True,
            "confirmation_text": "AUTHORIZE",
        },
    )
    if dup.status_code != 409:
        # Fast mock may already have finished; that's fine
        assert dup.status_code == 200

    deadline = time.monotonic() + 8.0
    status = "running"
    while time.monotonic() < deadline:
        sess = anon_mock_client.get("/api/session").json()
        status = sess["status"]
        if status in {"completed", "stopped", "error"}:
            break
        time.sleep(0.1)
    assert status == "completed", status
    verdicts = {x["bssid"]: x["verdict"] for x in sess["results"]}
    assert verdicts["70:A7:41:12:34:56"] == "partially_protected"

    html = anon_mock_client.get(f"/api/report?fmt=html&session_id={sid}")
    assert html.status_code == 200
    assert "HomeLab-2G" in html.text
    assert "text/html" in html.headers["content-type"]

    csv_resp = anon_mock_client.get(f"/api/report?fmt=csv&session_id={sid}&download=1")
    assert csv_resp.status_code == 200
    assert "attachment" in csv_resp.headers["content-disposition"]
    assert "70:A7:41:12:34:56" in csv_resp.text

    sessions = anon_mock_client.get("/api/sessions").json()["sessions"]
    assert any(s["session_id"] == sid for s in sessions)


def test_report_path_traversal_blocked(anon_mock_client: TestClient):
    r = anon_mock_client.get("/api/report?fmt=json&session_id=../../etc/passwd")
    assert r.status_code in {400, 404, 422}
    r2 = anon_mock_client.get("/api/report?fmt=json&session_id=..%2F..%2Fconfig")
    assert r2.status_code in {400, 404, 422}


def test_scan_endpoint_mock(anon_mock_client: TestClient):
    r = anon_mock_client.post("/api/scan", json={"band": "5", "duration": 0.6})
    assert r.status_code == 200
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        if not anon_mock_client.get("/api/health").json()["scan_running"]:
            break
        time.sleep(0.1)
    assert not anon_mock_client.get("/api/health").json()["scan_running"]
    snap = anon_mock_client.get("/api/snapshot").json()
    assert snap["ap_count"] >= 3
