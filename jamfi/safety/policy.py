"""Allowlist-first authorization policy and hard session/packet budgets.

Replaces v1.0's indiscriminate `auto_select_all` / `'all'` targeting:
  - Nothing is ever targeted unless explicitly allowlisted by BSSID and/or ESSID (glob supported).
  - Hard denylists always win over allowlists and cannot be overridden at runtime.
  - Every session has a wall-clock deadline and per-target packet ceiling (no unbounded infinite floods).
"""

from __future__ import annotations

import fnmatch
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

from jamfi.capture.models import AccessPoint, normalize_mac


@dataclass
class ScopeDecision:
    target: AccessPoint
    allowed: bool
    reason: str
    warnings: list[str] = field(default_factory=list)


@dataclass
class ScopePolicy:
    allow_bssids: list[str] = field(default_factory=list)
    allow_essids: list[str] = field(default_factory=list)
    deny_bssids: list[str] = field(default_factory=list)
    deny_essids: list[str] = field(default_factory=list)
    max_duration_s: float = 60.0
    max_packets_per_target: int = 2000

    def __post_init__(self) -> None:
        self.allow_bssids = [m for m in (normalize_mac(b) for b in self.allow_bssids) if m]
        self.deny_bssids = [m for m in (normalize_mac(b) for b in self.deny_bssids) if m]
        self.allow_essids = [e.strip() for e in self.allow_essids if e and e.strip()]
        self.deny_essids = [e.strip() for e in self.deny_essids if e and e.strip()]
        if self.max_duration_s <= 0:
            raise ValueError("max_duration_s must be > 0 (unbounded infinite tests are not permitted)")
        if self.max_packets_per_target <= 0:
            raise ValueError("max_packets_per_target must be > 0")

    @property
    def has_allowlist(self) -> bool:
        return bool(self.allow_bssids or self.allow_essids)

    def _matches_essid(self, essid: str, patterns: list[str]) -> bool:
        lower = essid.lower()
        return any(fnmatch.fnmatchcase(lower, pat.lower()) for pat in patterns)

    def evaluate(self, ap: AccessPoint, *, client_mac: str | None = None) -> ScopeDecision:
        client_mac = normalize_mac(client_mac)
        warnings: list[str] = []
        if ap.bssid in self.deny_bssids:
            return ScopeDecision(ap, False, "Blocked by hard BSSID denylist")
        if self.deny_essids and ap.essid and self._matches_essid(ap.essid, self.deny_essids):
            return ScopeDecision(ap, False, "Blocked by hard ESSID denylist")
        if client_mac and client_mac in self.deny_bssids:
            return ScopeDecision(ap, False, "Blocked by hard client denylist")

        bssid_ok = ap.bssid in self.allow_bssids
        essid_ok = bool(ap.essid) and bool(self.allow_essids) and self._matches_essid(ap.essid, self.allow_essids)
        if not (bssid_ok or essid_ok):
            reason = (
                "Not in allowlist (pass --allow-bssid or --allow-essid for networks you are authorized to test)"
                if self.has_allowlist
                else "No explicit allowlist configured — refusing to target"
            )
            return ScopeDecision(ap, False, reason)

        if not self.allow_bssids and essid_ok:
            warnings.append("Matched by ESSID pattern; verify BSSID belongs to your scope (ESSIDs are not unique)")
        if client_mac and client_mac not in ap.client_macs:
            warnings.append(f"Client {client_mac} was not observed associated to {ap.bssid} during scan")
        expected = ap.security.deauth_effective_expected
        if expected is False:
            warnings.append(
                f"{ap.security.security.value} / {ap.security.pmf.label}: unauthenticated deauth is expected "
                "to be ignored — running as a protection-verification test"
            )
        elif expected is None:
            warnings.append("PMF status unknown from passive CSV; verifying live client response")

        return ScopeDecision(ap, True, "Allowlisted", warnings=warnings)

    def partition(
        self, aps: Iterable[AccessPoint], *, client_mac: str | None = None
    ) -> tuple[list[AccessPoint], list[ScopeDecision]]:
        approved: list[AccessPoint] = []
        decisions: list[ScopeDecision] = []
        for ap in aps:
            dec = self.evaluate(ap, client_mac=client_mac)
            decisions.append(dec)
            if dec.allowed:
                approved.append(ap)
        return approved, decisions


@dataclass
class AuditBudget:
    """Tracks wall-clock and per-target packet ceilings across an audit session."""

    max_duration_s: float = 60.0
    max_packets_per_target: int = 2000
    started_at: float = field(default_factory=time.monotonic)
    sent_by_target: dict[str, int] = field(default_factory=dict)

    @classmethod
    def from_policy(cls, policy: ScopePolicy) -> AuditBudget:
        return cls(max_duration_s=policy.max_duration_s, max_packets_per_target=policy.max_packets_per_target)

    @property
    def elapsed(self) -> float:
        return time.monotonic() - self.started_at

    @property
    def remaining_s(self) -> float:
        return max(0.0, self.max_duration_s - self.elapsed)

    @property
    def expired(self) -> bool:
        return self.elapsed >= self.max_duration_s

    def remaining_packets(self, bssid: str) -> int:
        return max(0, self.max_packets_per_target - self.sent_by_target.get(bssid, 0))

    def allowance(self, bssid: str, requested: int) -> int:
        if self.expired:
            return 0
        return max(0, min(requested, self.remaining_packets(bssid)))

    def record(self, bssid: str, count: int) -> None:
        if count > 0:
            self.sent_by_target[bssid] = self.sent_by_target.get(bssid, 0) + count

    @property
    def total_sent(self) -> int:
        return sum(self.sent_by_target.values())

    def all_exhausted(self, bssids: Iterable[str]) -> bool:
        targets = list(bssids)
        return bool(targets) and all(self.remaining_packets(b) == 0 for b in targets)


def confirm_authorization(
    approved: list[AccessPoint],
    *,
    assume_yes: bool = False,
    interactive: bool = True,
    input_fn: Callable[[str], str] = input,
) -> bool:
    """Require explicit --yes-i-am-authorized in scripts or an interactive 'YES' confirmation."""
    if not approved:
        return False
    if assume_yes:
        return True
    if not interactive:
        return False
    prompt = (
        f"\nYou are about to test {len(approved)} allowlisted network(s). "
        "Type YES to confirm you own or have written authorization: "
    )
    try:
        return input_fn(prompt).strip() == "YES"
    except (EOFError, KeyboardInterrupt):
        return False
