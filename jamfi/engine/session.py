"""AuditSession orchestrator: scope enforcement, multi-adapter scheduling, verification, and logging."""

from __future__ import annotations

import logging
import queue
import threading
import time
from collections.abc import Callable
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from jamfi.capture.mock import MockRadioSimulator
from jamfi.capture.models import AccessPoint, ScanSnapshot
from jamfi.capture.sniffer import LiveObserver, WirelessEvent
from jamfi.config import AppConfig
from jamfi.engine.actions import InjectionBackend
from jamfi.engine.scheduler import AdapterStats, ChannelScheduler, TargetSpec
from jamfi.engine.verify import ResilienceVerdict, TargetVerification
from jamfi.reporting.store import SessionStore
from jamfi.safety.policy import AuditBudget, ScopePolicy
from jamfi.system.interfaces import list_interfaces
from jamfi.system.monitor import MonitorModeError, MonitorSession, set_channel

log = logging.getLogger(__name__)

Listener = Callable[[str, dict[str, Any]], None]


def _wall_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def assign_targets_to_adapters(specs: list[TargetSpec], adapters: list[str]) -> dict[str, list[TargetSpec]]:
    """Assign whole (band, channel) groups to adapters to minimize per-adapter channel hopping.

    A single channel is never split across two adapters. With multiple adapters, 2.4 GHz and 5/6 GHz
    groups naturally separate when possible; remaining groups are greedily balanced by channel count.
    """
    result: dict[str, list[TargetSpec]] = {a: [] for a in adapters}
    if not adapters or not specs:
        return result
    if len(adapters) == 1:
        result[adapters[0]] = list(specs)
        return result

    temp = ChannelScheduler.group_targets(specs)
    groups = sorted(temp, key=lambda g: (g.band.value, -g.weight, g.channel))
    channel_load = {a: 0 for a in adapters}
    for group in groups:
        # Prefer an adapter that already covers this band, otherwise least-loaded adapter
        def cost(adapter: str, grp: Any = group) -> tuple[int, int]:
            existing_bands = {t.band for t in result[adapter]}
            band_penalty = 0 if (not existing_bands or grp.band in existing_bands) else 1
            return (band_penalty if len(adapters) == 2 else 0, channel_load[adapter])

        chosen = min(adapters, key=cost)
        result[chosen].extend(group.targets)
        channel_load[chosen] += 1
    return result


class AuditSession:
    def __init__(
        self,
        *,
        cfg: AppConfig,
        policy: ScopePolicy,
        snapshot: ScanSnapshot,
        adapters: list[str],
        backend: InjectionBackend,
        client_mac: str | None = None,
        mock: bool = False,
        dry_run: bool = False,
        kill_interfering: bool = False,
        observer: LiveObserver | None = None,
        pcap_path: Path | None = None,
        oui: Any = None,
        simulator: MockRadioSimulator | None = None,
        store: SessionStore | None = None,
        channel_setter: Callable[[str, int, Any], None] = set_channel,
        verify_grace_s: float = 2.5,
    ) -> None:
        if not adapters:
            raise ValueError("At least one adapter is required")
        self.cfg = cfg
        self.policy = policy
        self.snapshot = snapshot
        self.requested_adapters = list(adapters)
        self.backend = backend
        self.client_mac = client_mac
        self.mock = mock
        self.dry_run = dry_run
        self.kill_interfering = kill_interfering
        self.observer = observer
        self._owns_observer = False
        self.pcap_path = pcap_path
        self.oui = oui
        self.simulator = simulator if simulator is not None else (MockRadioSimulator() if mock else None)
        self.store = store
        self.channel_setter = channel_setter
        self.verify_grace_s = verify_grace_s

        self.session_id = store.session_id if store else SessionStore.new_session_id()
        self.stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._listeners: list[Listener] = []
        self._lock = threading.Lock()
        self.started_at: str | None = None
        self.finished_at: str | None = None
        self.status: str = "idle"  # idle | running | stopping | completed | stopped | error
        self.error: str | None = None
        self.budget = AuditBudget.from_policy(policy)
        self.verifications: dict[str, TargetVerification] = {}
        self.scheduler: ChannelScheduler | None = None
        self.recent_events: list[dict[str, Any]] = []
        self.final_doc: dict[str, Any] | None = None
        self._resolved_at: dict[str, float] = {}
        self._last_recovery_attempt: dict[str, float] = {}

        self.approved, self.decisions = policy.partition(snapshot.aps.values(), client_mac=client_mac)
        self._specs: list[TargetSpec] = []
        for ap in self.approved:
            spec = self._make_spec(ap)
            self._specs.append(spec)
            self.verifications[spec.key] = TargetVerification(
                bssid=ap.bssid,
                essid=ap.essid,
                channel=ap.channel,
                band=ap.band.label,
                client_mac=client_mac,
            )

    def _make_spec(self, ap: AccessPoint) -> TargetSpec:
        return TargetSpec(
            bssid=ap.bssid,
            channel=ap.channel,
            band=ap.band,
            client_mac=self.client_mac,
            essid=ap.essid,
            client_count=len(ap.client_macs),
            data_packets=ap.data_packets,
        )

    def add_listener(self, fn: Listener) -> None:
        self._listeners.append(fn)

    def _emit(self, kind: str, data: dict[str, Any]) -> None:
        event = {"kind": kind, "ts": _wall_iso(), **data}
        with self._lock:
            self.recent_events.append(event)
            self.recent_events = self.recent_events[-200:]
        for fn in list(self._listeners):
            try:
                fn(kind, event)
            except Exception:  # noqa: BLE001 - UI listeners must never crash the radio loop
                log.debug("Listener error", exc_info=True)

    def _log(
        self, kind: str, payload: dict[str, Any], *, bssid: str | None = None, client_mac: str | None = None
    ) -> None:
        if self.store:
            self.store.record(kind, payload, bssid=bssid, client_mac=client_mac)
        self._emit(kind, payload)

    # ------------------------------------------------------------------ lifecycle
    def run(self) -> dict[str, Any]:
        self.started_at = _wall_iso()
        self.status = "running"
        self.budget = AuditBudget.from_policy(self.policy)
        if self.store:
            self.store.start_session(
                "audit",
                {
                    "mock": self.mock,
                    "dry_run": self.dry_run,
                    "adapters": self.requested_adapters,
                    "allow_bssids": self.policy.allow_bssids,
                    "allow_essids": self.policy.allow_essids,
                    "max_duration_s": self.policy.max_duration_s,
                    "max_packets_per_target": self.policy.max_packets_per_target,
                },
            )
        for dec in self.decisions:
            self._emit(
                "scope",
                {
                    "bssid": dec.target.bssid,
                    "essid": dec.target.essid,
                    "allowed": dec.allowed,
                    "reason": dec.reason,
                    "warnings": dec.warnings,
                },
            )

        if not self.approved:
            self.error = "No allowlisted targets approved by scope policy"
            self.status = "error"
            self.error = self.error
            self._log("error", {"message": self.error})
            return self._finalize()

        skipped_no_channel = [s.bssid for s in self._specs if s.channel is None]
        for bssid in skipped_no_channel:
            self._emit(
                "warning", {"message": f"Target {bssid} has unknown channel; skipping until channel is observed"}
            )

        assignment = assign_targets_to_adapters(self._specs, self.requested_adapters)
        self.scheduler = ChannelScheduler(
            assignment,
            base_dwell_ms=self.cfg.audit.dwell_ms,
            min_dwell_ms=max(60, self.cfg.audit.dwell_ms // 2),
        )
        if self.scheduler.active_channel_count() == 0:
            self.error = "None of the allowlisted targets have a known channel"
            self.status = "error"
            self._log("error", {"message": self.error})
            return self._finalize()

        self._emit(
            "started",
            {
                "session_id": self.session_id,
                "targets": [a.bssid for a in self.approved],
                "scheduler": self.scheduler.summary(),
            },
        )

        try:
            with ExitStack() as stack:
                active_adapters = list(self.requested_adapters)
                if not self.mock and not self.dry_run:
                    mon_ifaces: list[str] = []
                    for req in self.requested_adapters:
                        mon = stack.enter_context(MonitorSession(req, kill_interfering=self.kill_interfering))
                        mon_ifaces.append(mon)
                    if mon_ifaces != self.requested_adapters:
                        remapped: dict[str, list[TargetSpec]] = {}
                        for req, mon in zip(self.requested_adapters, mon_ifaces, strict=True):
                            remapped.setdefault(mon, []).extend(assignment.get(req, []))
                        active_adapters = mon_ifaces
                        self.scheduler = ChannelScheduler(
                            remapped,
                            base_dwell_ms=self.cfg.audit.dwell_ms,
                            min_dwell_ms=max(60, self.cfg.audit.dwell_ms // 2),
                        )

                if self.observer is None and not self.mock and not self.dry_run:
                    self.observer = LiveObserver(
                        active_adapters[0],
                        oui=self.oui,
                        pcap_path=self.pcap_path,
                        pcap_scope_bssids={a.bssid for a in self.approved} if self.pcap_path else None,
                    )
                    self._owns_observer = True
                if self.observer is not None:
                    self.observer.start()
                try:
                    self._loop(active_adapters)
                finally:
                    if self.observer is not None:
                        self.observer.stop()
        except Exception as exc:  # noqa: BLE001
            log.exception("Audit session failed")
            self.error = str(exc)
            self.status = "error"
            self._emit("error", {"message": self.error})
        finally:
            self.backend.close()

        return self._finalize()

    def _loop(self, active_adapters: list[str]) -> None:
        assert self.scheduler is not None
        list(self.verifications)
        while not self.stop_event.is_set():
            if self.budget.expired:
                self._emit("info", {"message": "Session duration budget reached"})
                break
            if self.budget.all_exhausted(s.bssid for s in self._specs if s.channel is not None):
                # Allow a brief observation tail so delayed reconnects are captured
                self._drain_events()
                if self._all_settled():
                    break
            if self.cfg.audit.verify_reconnect and self._all_conclusive_and_settled():
                self._emit("info", {"message": "All targets reached conclusive verdicts; stopping early"})
                break
            if all(self.scheduler.stats[a].degraded for a in active_adapters):
                self._try_recover_adapters(active_adapters)
                if all(self.scheduler.stats[a].degraded for a in active_adapters):
                    raise MonitorModeError("All adapters degraded and recovery failed")

            for step in self.scheduler.tick():
                if self.stop_event.is_set() or self.budget.expired:
                    break
                stats: AdapterStats = self.scheduler.stats[step.adapter]
                if step.channel_changed and not self.mock and not self.dry_run:
                    try:
                        self.channel_setter(step.adapter, step.channel, step.band)
                    except MonitorModeError as exc:
                        self.scheduler.mark_channel_error(step.adapter, str(exc))
                        self._emit("adapter_warning", {"adapter": step.adapter, "message": str(exc)})
                        self._try_recover_adapters([step.adapter])
                        continue

                for target in step.targets:
                    if self.stop_event.is_set() or self.budget.expired:
                        break
                    key = target.key
                    ver = self.verifications[key]
                    if ver.is_conclusive and self.cfg.audit.verify_reconnect:
                        continue
                    allowance = self.budget.allowance(target.bssid, self.cfg.audit.burst_packets)
                    if allowance <= 0:
                        continue
                    res = self.backend.send_burst(
                        step.adapter,
                        target,
                        allowance,
                        frame_type=self.cfg.audit.frame_type,
                        reason_code=self.cfg.audit.reason_code,
                        interval_ms=self.cfg.audit.burst_interval_ms,
                        stop_event=self.stop_event,
                    )
                    self.budget.record(target.bssid, res.sent)
                    ver.record_burst(res.sent)
                    stats.bursts += 1
                    stats.packets_sent += res.sent
                    if self.simulator is not None and res.sent > 0:
                        self.simulator.on_burst(target.bssid, target.client_mac, frame_type=self.cfg.audit.frame_type)
                    self._log(
                        "burst",
                        {
                            "bssid": res.bssid,
                            "client_mac": res.client_mac,
                            "adapter": step.adapter,
                            "channel": step.channel,
                            "sent": res.sent,
                            "frame_type": res.frame_type,
                            "backend": res.backend,
                            "error": res.error,
                        },
                        bssid=res.bssid,
                        client_mac=res.client_mac,
                    )
                    if res.error:
                        self.scheduler.mark_channel_error(step.adapter, res.error)
                        self._emit("adapter_warning", {"adapter": step.adapter, "message": res.error})
                        self._try_recover_adapters([step.adapter])
                        break
                self._drain_events()

            self._drain_events()
            self._update_provisional_verdicts()
            time.sleep(0.02)

    def _try_recover_adapters(self, adapters: list[str]) -> None:
        if self.mock or self.dry_run or self.scheduler is None:
            return
        now = time.monotonic()
        present = {i.name for i in list_interfaces(with_phy=False)}
        for adapter in adapters:
            if not self.scheduler.stats[adapter].degraded:
                continue
            if now - self._last_recovery_attempt.get(adapter, 0.0) < 5.0:
                continue
            self._last_recovery_attempt[adapter] = now
            if adapter in present:
                # Interface exists again (USB re-enumerated or driver recovered) — clear degraded flag
                self.scheduler.recover_adapter(adapter)
                self._emit("info", {"message": f"Adapter {adapter} recovered and rejoined schedule"})
            else:
                self._emit(
                    "warning",
                    {"message": f"Adapter {adapter} missing from system; reconnect USB adapter to resume"},
                )

    def _drain_events(self) -> None:
        events: list[WirelessEvent] = []
        if self.simulator is not None:
            events.extend(self.simulator.poll())
        if self.observer is not None:
            while True:
                try:
                    events.append(self.observer.events.get_nowait())
                except queue.Empty:
                    break

        channel_updated = False
        for ev in events:
            if not ev.bssid:
                continue
            matching = [k for k, v in self.verifications.items() if v.bssid == ev.bssid]
            if not matching:
                continue
            for key in matching:
                ver = self.verifications[key]
                if ver.client_mac and ev.client_mac and ver.client_mac != ev.client_mac:
                    continue
                if ev.kind == "disconnect":
                    ver.record_disconnect(ev.client_mac, time.monotonic())
                    self._resolved_at.pop(key, None)
                elif ev.kind in {"reassoc", "assoc"} and ev.client_mac:
                    ver.record_reconnect(ev.client_mac, time.monotonic())
                elif ev.kind == "handshake" and ev.client_mac:
                    ver.record_handshake(ev.client_mac)
                elif ev.kind == "channel_change" and ev.channel:
                    ap = self.snapshot.aps.get(ev.bssid)
                    if ap:
                        ap.channel = ev.channel
                        channel_updated = True
                    for spec in self._specs:
                        if spec.bssid == ev.bssid:
                            spec.channel = ev.channel
                    ver.channel = ev.channel
                if ev.kind in {"disconnect", "reassoc", "handshake", "channel_change"}:
                    ver.classify(self.snapshot.aps[ev.bssid])
                self._log(
                    ev.kind,
                    {"bssid": ev.bssid, "client_mac": ev.client_mac, "channel": ev.channel, **ev.detail},
                    bssid=ev.bssid,
                    client_mac=ev.client_mac,
                )
        if channel_updated and self.scheduler is not None:
            repartitioned = assign_targets_to_adapters(self._specs, list(self.scheduler.stats))
            for adapter, specs in repartitioned.items():
                self.scheduler.update_targets(adapter, specs)

    def _update_provisional_verdicts(self) -> None:
        now = time.monotonic()
        for key, ver in self.verifications.items():
            if key in self._resolved_at:
                continue
            ap = self.snapshot.aps[ver.bssid]
            if ver.packets_sent == 0:
                continue
            forced = bool(ver.reconnects or ver.handshakes)
            # PMF-required targets can be confirmed once bursts have been sent and grace elapsed
            pmf_confirmed = ap.security.deauth_effective_expected is False and (
                ver.last_burst_at is not None and now - ver.last_burst_at >= min(self.verify_grace_s, 1.0)
            )
            if forced or pmf_confirmed:
                ver.classify(ap)
                if ver.is_conclusive:
                    self._resolved_at[key] = now
                    self._emit(
                        "verdict",
                        {
                            "bssid": ver.bssid,
                            "verdict": ver.verdict.value,
                            "label": ver.verdict.label,
                            "result": ver.to_dict(),
                        },
                    )

    def _all_conclusive_and_settled(self) -> bool:
        if not self.verifications:
            return False
        now = time.monotonic()
        for key, ver in self.verifications.items():
            if ver.bssid not in self.snapshot.aps or self.snapshot.aps[ver.bssid].channel is None:
                continue
            if not ver.is_conclusive:
                return False
            resolved = self._resolved_at.get(key)
            if resolved is None or now - resolved < self.verify_grace_s:
                return False
        return True

    def _all_settled(self) -> bool:
        last = [v.last_burst_at for v in self.verifications.values() if v.last_burst_at is not None]
        if not last:
            return True
        return time.monotonic() - max(last) >= self.verify_grace_s

    def _result_dict(self, ver: TargetVerification, *, classify_now: bool) -> dict[str, Any]:
        ap = self.snapshot.aps[ver.bssid]
        if classify_now:
            ver.classify(ap)
        r = ver.to_dict()
        r["security"] = ap.security.summary()
        r["pmf"] = ap.security.pmf.label
        return r

    def _build_doc(self, *, classify_now: bool) -> dict[str, Any]:
        allowlist = [f"bssid:{b}" for b in self.policy.allow_bssids] + [f"essid:{e}" for e in self.policy.allow_essids]
        results = [self._result_dict(v, classify_now=classify_now) for v in self.verifications.values()]
        return {
            "session_id": self.session_id,
            "started_at": self.started_at,
            "finished_at": self.finished_at,
            "status": self.status,
            "error": self.error,
            "mock": self.mock,
            "dry_run": self.dry_run,
            "allowlist": allowlist,
            "elapsed_s": round(self.budget.elapsed, 2),
            "total_packets_sent": self.budget.total_sent,
            "scheduler": self.scheduler.summary() if self.scheduler else {},
            "snapshot": self.snapshot.to_dict(),
            "results": results,
            "events": list(self.recent_events[-50:]),
        }

    def preview_doc(self) -> dict[str, Any]:
        """Side-effect-free snapshot of current results for live UI/report downloads."""
        if self.final_doc is not None:
            return self.final_doc
        return self._build_doc(classify_now=False)

    def _finalize(self) -> dict[str, Any]:
        if self.final_doc is not None:
            return self.final_doc
        if self.status in {"running", "stopping"}:
            self.status = "stopped" if self.stop_event.is_set() else "completed"
        self.finished_at = _wall_iso()
        doc = self._build_doc(classify_now=True)
        self.final_doc = doc
        if self.store:
            self.store.finish_session(doc, status=self.status)
            self.store.close()
        self._emit(
            "finished",
            {"session_id": self.session_id, "status": self.status, "results": doc["results"]},
        )
        return self.final_doc

    # ------------------------------------------------------------------ async & state
    def start_background(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            raise RuntimeError("Session already running")
        self._thread = threading.Thread(target=self.run, name=f"jamfi-{self.session_id}", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self.status == "running":
            self.status = "stopping"
        self.stop_event.set()

    def join(self, timeout: float | None = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    def state(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "status": self.status,
            "error": self.error,
            "mock": self.mock,
            "started_at": self.started_at,
            "elapsed_s": round(self.budget.elapsed, 2),
            "remaining_s": round(self.budget.remaining_s, 2),
            "total_packets_sent": self.budget.total_sent,
            "scheduler": self.scheduler.summary() if self.scheduler else {},
            "results": [self._result_dict(v, classify_now=False) for v in self.verifications.values()],
            "recent_events": list(self.recent_events[-30:]),
            "verdicts_conclusive": sum(
                1 for v in self.verifications.values() if v.verdict != ResilienceVerdict.PENDING
            ),
        }


def build_pcap_path(session_dir: str | Path, session_id: str) -> Path:
    return Path(session_dir) / f"{session_id}.pcap"
