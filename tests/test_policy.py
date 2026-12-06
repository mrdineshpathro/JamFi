import time
from pathlib import Path

import pytest

from jamfi.capture.airodump import load_scan_files
from jamfi.capture.models import AccessPoint, PMFMode, SecurityProfile, SecurityType
from jamfi.safety.policy import AuditBudget, ScopePolicy, confirm_authorization

FIXTURES = Path(__file__).parent / "fixtures"


@pytest.fixture()
def aps():
    return list(load_scan_files(FIXTURES / "scan_mixed-01.csv").aps.values())


def test_empty_allowlist_refuses_everything(aps):
    approved, decisions = ScopePolicy().partition(aps)
    assert approved == []
    assert all(not d.allowed for d in decisions)
    assert "No explicit allowlist" in decisions[0].reason


def test_bssid_allowlist_and_hard_denylist(aps):
    pol = ScopePolicy(allow_bssids=["70:a7:41:12:34:56", "5C:62:8B:AA:BB:CC"])
    approved, _ = pol.partition(aps)
    assert {a.bssid for a in approved} == {"70:A7:41:12:34:56", "5C:62:8B:AA:BB:CC"}

    pol.deny_bssids = ["5c:62:8b:aa:bb:cc"]
    pol.__post_init__()
    approved, decisions = pol.partition(aps)
    assert {a.bssid for a in approved} == {"70:A7:41:12:34:56"}
    denied = [d for d in decisions if d.target.bssid == "5C:62:8B:AA:BB:CC"][0]
    assert "hard BSSID denylist" in denied.reason


def test_essid_glob_allowlist_and_deny_essid(aps):
    pol = ScopePolicy(allow_essids=["homelab-*"], deny_essids=["*-6E"])
    approved, _ = pol.partition(aps)
    names = {a.essid for a in approved}
    assert names == {"HomeLab-2G", "HomeLab-5G"}
    for ap in approved:
        dec = pol.evaluate(ap)
        assert dec.warnings  # warns ESSID patterns aren't unique


def test_pmf_required_ap_warns_but_allowed_for_verification():
    ap = AccessPoint(
        bssid="70:A7:41:12:34:57",
        essid="SecureLab",
        security=SecurityProfile(security=SecurityType.WPA3, pmf=PMFMode.REQUIRED),
    )
    dec = ScopePolicy(allow_bssids=[ap.bssid]).evaluate(ap)
    assert dec.allowed is True
    assert any("expected" in w and "ignored" in w for w in dec.warnings)


def test_invalid_budgets_rejected():
    with pytest.raises(ValueError):
        ScopePolicy(max_duration_s=0)
    with pytest.raises(ValueError):
        ScopePolicy(max_packets_per_target=-1)


def test_audit_budget_enforces_packet_and_time_caps():
    budget = AuditBudget(max_duration_s=10.0, max_packets_per_target=50)
    b = "70:A7:41:12:34:56"
    assert budget.allowance(b, 32) == 32
    budget.record(b, 32)
    assert budget.allowance(b, 32) == 18
    budget.record(b, 18)
    assert budget.allowance(b, 10) == 0
    assert budget.all_exhausted([b]) is True
    assert budget.total_sent == 50

    timed = AuditBudget(max_duration_s=1.0, max_packets_per_target=100, started_at=time.monotonic() - 2.0)
    assert timed.expired is True
    assert timed.allowance(b, 10) == 0


def test_confirm_authorization():
    ap = AccessPoint(bssid="70:A7:41:12:34:56")
    assert confirm_authorization([ap], assume_yes=True) is True
    assert confirm_authorization([ap], interactive=False) is False
    assert confirm_authorization([ap], interactive=True, input_fn=lambda _: "yes") is False
    assert confirm_authorization([ap], interactive=True, input_fn=lambda _: "YES") is True
    assert confirm_authorization([], assume_yes=True) is False
