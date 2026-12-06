"""FastAPI application serving the JamFi live dashboard and REST/WebSocket APIs.

Security properties:
  - Random per-launch bearer token by default (anonymous access only when explicitly enabled in --mock mode).
  - Relative browser URLs (`/api/*`, `/ws`) — never hardcodes localhost so reverse proxies/previews work.
  - No X-Frame-Options DENY / restrictive frame-ancestors so sandboxed iframe previews work.
  - Active audits require BOTH `confirm_authorization: true` and `confirmation_text == "AUTHORIZE"`,
    plus explicit allowlists and bounded time/packet budgets enforced server-side by ScopePolicy.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
import secrets
import sqlite3
import threading
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, HTTPException, Query, Request, WebSocket, WebSocketDisconnect
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from jamfi import __version__
from jamfi.capture.airodump import AirodumpRunner
from jamfi.capture.mock import MockScanner
from jamfi.capture.models import ScanSnapshot
from jamfi.capture.oui import OUILookup
from jamfi.capture.sniffer import LiveObserver
from jamfi.config import AppConfig, validate_config
from jamfi.engine.actions import create_backend
from jamfi.engine.session import AuditSession, build_pcap_path
from jamfi.reporting.report import render_report
from jamfi.reporting.store import SessionStore
from jamfi.safety.policy import ScopePolicy
from jamfi.system.interfaces import list_interfaces
from jamfi.system.monitor import MonitorSession
from jamfi.system.privileges import missing_capabilities

log = logging.getLogger(__name__)

STATIC_DIR = Path(__file__).parent / "static"
SESSION_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,80}$")
MAX_WEB_DURATION_S = 3600.0
MAX_WEB_PACKETS = 100_000


class ScanRequest(BaseModel):
    interface: str | None = None
    band: str = "all"
    duration: float = Field(default=5.0, gt=0.0, le=300.0)
    live: bool = False


class AuditStartRequest(BaseModel):
    allow_bssids: list[str] = Field(default_factory=list, max_length=64)
    allow_essids: list[str] = Field(default_factory=list, max_length=32)
    deny_bssids: list[str] = Field(default_factory=list, max_length=256)
    adapters: list[str] = Field(default_factory=list, max_length=8)
    client_mac: str | None = None
    duration_s: float = Field(default=30.0, gt=0.5, le=MAX_WEB_DURATION_S)
    max_packets: int = Field(default=1000, gt=0, le=MAX_WEB_PACKETS)
    backend: str | None = None
    frame_type: str = Field(default="deauth", pattern="^(deauth|disassoc)$")
    burst_packets: int = Field(default=16, gt=0, le=512)
    handshake_capture: bool = False
    confirm_authorization: bool = False
    confirmation_text: str = ""


class LiveToggleRequest(BaseModel):
    enabled: bool


def create_app(
    cfg: AppConfig | None = None,
    *,
    mock: bool = False,
    token: str | None = None,
    allow_anonymous_mock: bool = False,
) -> FastAPI:
    cfg = validate_config(cfg or AppConfig())
    resolved_token = token or secrets.token_urlsafe(24)
    anonymous = bool(mock and allow_anonymous_mock)

    state: dict[str, Any] = {
        "cfg": cfg,
        "mock": mock,
        "token": resolved_token,
        "anonymous": anonymous,
        "lock": threading.RLock(),
        "oui": OUILookup.from_file(cfg.oui_file),
        "snapshot": ScanSnapshot(interface=""),
        "session": None,
        "last_doc": None,
        "scan_running": False,
        "scan_error": None,
        "scan_stop": threading.Event(),
        "ambient_live": False,
        "ws_queues": set(),
        "loop": None,
        "mock_scanner": MockScanner(oui=OUILookup.from_file(cfg.oui_file)) if mock else None,
    }
    if mock and state["mock_scanner"] is not None:
        state["snapshot"] = state["mock_scanner"].scan("mock0mon")

    async def _broadcast(msg: dict[str, Any]) -> None:
        dead: list[asyncio.Queue[dict[str, Any]]] = []
        for q in list(state["ws_queues"]):
            try:
                q.put_nowait(msg)
            except asyncio.QueueFull:
                try:
                    q.get_nowait()
                    q.put_nowait(msg)
                except (asyncio.QueueEmpty, asyncio.QueueFull):
                    dead.append(q)
        for q in dead:
            state["ws_queues"].discard(q)

    def _threadsafe_broadcast(msg: dict[str, Any]) -> None:
        loop: asyncio.AbstractEventLoop | None = state["loop"]
        if loop is not None and not loop.is_closed():
            loop.call_soon_threadsafe(lambda: asyncio.create_task(_broadcast(msg)))

    def _snapshot_dict() -> dict[str, Any]:
        with state["lock"]:
            return state["snapshot"].to_dict()

    def _session_state() -> dict[str, Any]:
        session: AuditSession | None = state["session"]
        if session is not None:
            if session.final_doc is not None:
                state["last_doc"] = session.final_doc
            return session.state()
        if state["last_doc"] is not None:
            doc = state["last_doc"]
            return {
                "session_id": doc.get("session_id"),
                "status": doc.get("status", "completed"),
                "mock": doc.get("mock", mock),
                "elapsed_s": doc.get("elapsed_s", 0.0),
                "remaining_s": 0.0,
                "total_packets_sent": doc.get("total_packets_sent", 0),
                "scheduler": doc.get("scheduler", {}),
                "results": doc.get("results", []),
                "recent_events": doc.get("events", [])[-30:],
            }
        return {"status": "idle", "results": [], "recent_events": [], "total_packets_sent": 0, "scheduler": {}}

    async def _broadcaster() -> None:
        last_snap_ts: str | None = None
        tick = 0
        while True:
            try:
                await asyncio.sleep(0.5)
                tick += 1
                if state["mock"] and state["ambient_live"] and not state["scan_running"] and tick % 4 == 0:
                    scanner: MockScanner = state["mock_scanner"]
                    with state["lock"]:
                        prev = state["snapshot"]
                        running_session: AuditSession | None = state["session"]
                        if running_session is not None and running_session.status in {"running", "stopping"}:
                            # Update RF telemetry in place while preserving active audit target state
                            fresh = scanner.scan(prev.interface, previous=prev)
                            for bssid, ap in fresh.aps.items():
                                if bssid in prev.aps:
                                    prev.aps[bssid].power_dbm = ap.power_dbm
                                    prev.aps[bssid].record_signal()
                            snap_dict = prev.to_dict()
                        else:
                            state["snapshot"] = scanner.scan(prev.interface or "mock0mon", previous=prev)
                            snap_dict = state["snapshot"].to_dict()
                    last_snap_ts = snap_dict["timestamp"]
                    await _broadcast({"type": "snapshot", "data": snap_dict})

                snap_ts = _snapshot_dict()["timestamp"]
                if state["scan_running"] and tick % 2 == 0 and snap_ts != last_snap_ts:
                    last_snap_ts = snap_ts
                    await _broadcast({"type": "snapshot", "data": _snapshot_dict()})
                if tick % 2 == 0:
                    await _broadcast(
                        {
                            "type": "status",
                            "data": {
                                "session": _session_state(),
                                "scan_running": state["scan_running"],
                                "scan_error": state["scan_error"],
                                "ambient_live": state["ambient_live"],
                            },
                        }
                    )
            except asyncio.CancelledError:
                break
            except Exception:  # noqa: BLE001
                log.debug("Broadcaster error", exc_info=True)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        state["loop"] = asyncio.get_running_loop()
        task = asyncio.create_task(_broadcaster())
        try:
            yield
        finally:
            task.cancel()
            state["scan_stop"].set()
            session: AuditSession | None = state["session"]
            if session is not None and session.status in {"running", "stopping"}:
                session.stop()
                session.join(timeout=3.0)

    app = FastAPI(title="JamFi Dashboard", version=__version__, lifespan=lifespan, docs_url=None, redoc_url=None)
    app.state.token = resolved_token
    app.state.anonymous = anonymous
    app.state.mock = mock

    @app.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        resp: Response = await call_next(request)
        resp.headers["X-Content-Type-Options"] = "nosniff"
        resp.headers["Referrer-Policy"] = "no-referrer"
        resp.headers["Cache-Control"] = "no-store" if request.url.path.startswith("/api/") else "no-cache"
        return resp

    def _extract_token(request: Request) -> str:
        auth = request.headers.get("Authorization", "")
        if auth.startswith("Bearer "):
            return auth[7:].strip()
        header_tok = request.headers.get("X-JamFi-Token")
        if header_tok:
            return header_tok
        return request.query_params.get("token", "")

    def require_auth(request: Request) -> None:
        if state["anonymous"]:
            return
        supplied = _extract_token(request)
        if not supplied or not secrets.compare_digest(supplied, state["token"]):
            raise HTTPException(status_code=401, detail="Invalid or missing JamFi token")

    if STATIC_DIR.is_dir():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", include_in_schema=False)
    async def index() -> FileResponse:
        return FileResponse(STATIC_DIR / "index.html")

    @app.head("/", include_in_schema=False)
    async def index_head() -> Response:
        return Response(status_code=200, headers={"Content-Type": "text/html; charset=utf-8"})

    @app.get("/api/health")
    async def health() -> dict[str, Any]:
        return {
            "version": __version__,
            "mock": mock,
            "auth_required": not state["anonymous"],
            "scan_running": state["scan_running"],
            "missing_capabilities": [] if mock else missing_capabilities(),
        }

    @app.get("/api/config", dependencies=[Depends(require_auth)])
    async def get_config() -> dict[str, Any]:
        return {
            "scan": {"band": cfg.scan.band, "duration": cfg.scan.duration, "sort_by": cfg.scan.sort_by},
            "audit": {
                "max_duration": cfg.audit.max_duration,
                "max_packets_per_target": cfg.audit.max_packets_per_target,
                "backend": "mock" if mock else cfg.audit.backend,
                "frame_type": cfg.audit.frame_type,
                "burst_packets": cfg.audit.burst_packets,
            },
            "safety": {
                "allow_bssids": cfg.safety.allow_bssids,
                "allow_essids": cfg.safety.allow_essids,
                "deny_bssids": cfg.safety.deny_bssids,
                "deny_essids": cfg.safety.deny_essids,
            },
            "web_limits": {"max_duration_s": MAX_WEB_DURATION_S, "max_packets": MAX_WEB_PACKETS},
        }

    @app.get("/api/interfaces", dependencies=[Depends(require_auth)])
    async def interfaces() -> dict[str, Any]:
        if mock:
            return {
                "interfaces": [
                    {
                        "name": "mock0",
                        "mode": "monitor",
                        "driver": "sim-mt7921au",
                        "supports_monitor": True,
                        "bands": ["2.4 GHz", "5 GHz", "6 GHz"],
                    },
                    {
                        "name": "mock1",
                        "mode": "monitor",
                        "driver": "sim-mt7612u",
                        "supports_monitor": True,
                        "bands": ["2.4 GHz", "5 GHz"],
                    },
                ]
            }
        return {"interfaces": [i.to_dict() for i in list_interfaces()]}

    @app.get("/api/snapshot", dependencies=[Depends(require_auth)])
    async def get_snapshot() -> dict[str, Any]:
        return _snapshot_dict()

    def _run_scan(req: ScanRequest) -> None:
        state["scan_stop"].clear()
        try:
            if mock:
                scanner: MockScanner = state["mock_scanner"]
                iface = f"{req.interface or 'mock0'}mon"
                steps = max(1, min(6, int(req.duration)))
                for _ in range(steps):
                    if state["scan_stop"].is_set():
                        break
                    time.sleep(min(0.6, req.duration / steps))
                    with state["lock"]:
                        state["snapshot"] = scanner.scan(iface, band=req.band, previous=state["snapshot"])
                    _threadsafe_broadcast({"type": "snapshot", "data": _snapshot_dict()})
            else:
                ifaces = list_interfaces(with_phy=False)
                live_iface = req.interface or (ifaces[0].name if len(ifaces) == 1 else None)
                if not live_iface:
                    raise RuntimeError("Select a wireless interface first")
                with MonitorSession(live_iface) as mon:
                    obs = LiveObserver(mon, oui=state["oui"]) if req.live else None
                    if obs:
                        obs.start()
                    try:
                        if obs:
                            deadline = time.monotonic() + req.duration
                            with state["lock"]:
                                base = ScanSnapshot(interface=mon)
                                state["snapshot"] = base
                            while time.monotonic() < deadline and not state["scan_stop"].is_set():
                                time.sleep(0.5)
                                with state["lock"]:
                                    obs.apply_to_snapshot(state["snapshot"])
                                    state["snapshot"].timestamp = ScanSnapshot().timestamp
                                _threadsafe_broadcast({"type": "snapshot", "data": _snapshot_dict()})
                        else:
                            snap = AirodumpRunner(state["oui"]).scan(
                                mon, req.duration, band=req.band, stop_event=state["scan_stop"]
                            )
                            with state["lock"]:
                                state["snapshot"] = state["snapshot"].merge(snap)
                    finally:
                        if obs:
                            obs.stop()
        except Exception as exc:  # noqa: BLE001
            state["scan_error"] = str(exc)
            log.warning("Web scan failed: %s", exc)
        finally:
            state["scan_running"] = False
            _threadsafe_broadcast({"type": "snapshot", "data": _snapshot_dict()})

    @app.post("/api/scan", dependencies=[Depends(require_auth)])
    async def start_scan(req: ScanRequest) -> dict[str, Any]:
        session: AuditSession | None = state["session"]
        if session is not None and session.status in {"running", "stopping"}:
            raise HTTPException(status_code=409, detail="Stop the active audit before scanning")
        if state["scan_running"]:
            raise HTTPException(status_code=409, detail="A scan is already running")
        if req.band.lower() not in {"all", "both", "2.4", "5", "6", "a", "bg", "abg"}:
            raise HTTPException(status_code=422, detail="Invalid band")
        state["scan_error"] = None
        state["scan_running"] = True
        threading.Thread(target=_run_scan, args=(req,), name="jamfi-web-scan", daemon=True).start()
        return {"ok": True, "scan_running": True}

    @app.post("/api/scan/stop", dependencies=[Depends(require_auth)])
    async def stop_scan() -> dict[str, Any]:
        state["scan_stop"].set()
        return {"ok": True}

    @app.post("/api/live", dependencies=[Depends(require_auth)])
    async def toggle_live(req: LiveToggleRequest) -> dict[str, Any]:
        if not mock:
            raise HTTPException(
                status_code=400, detail="Ambient toggle is only for --mock demos; use Scan (live) on hardware"
            )
        state["ambient_live"] = req.enabled
        return {"ok": True, "ambient_live": state["ambient_live"]}

    @app.get("/api/session", dependencies=[Depends(require_auth)])
    async def get_session() -> dict[str, Any]:
        return _session_state()

    @app.post("/api/audit/start", dependencies=[Depends(require_auth)])
    async def start_audit(req: AuditStartRequest) -> dict[str, Any]:
        if not req.confirm_authorization or req.confirmation_text != "AUTHORIZE":
            raise HTTPException(
                status_code=400,
                detail="Explicit authorization required: check the authorization box and type AUTHORIZE.",
            )
        session: AuditSession | None = state["session"]
        if session is not None and session.status in {"running", "stopping"}:
            raise HTTPException(status_code=409, detail="An audit session is already running")
        if state["scan_running"]:
            state["scan_stop"].set()
            raise HTTPException(status_code=409, detail="Wait for the active scan to finish first")

        local_cfg = AppConfig(
            oui_file=cfg.oui_file,
            session_dir=cfg.session_dir,
            report_dir=cfg.report_dir,
            scan=cfg.scan,
            ui=cfg.ui,
            web=cfg.web,
        )
        local_cfg.audit = cfg.audit.__class__(**{**cfg.audit.__dict__})
        local_cfg.audit.frame_type = req.frame_type
        local_cfg.audit.burst_packets = req.burst_packets
        local_cfg.audit.max_duration = req.duration_s
        local_cfg.audit.max_packets_per_target = req.max_packets
        local_cfg.audit.backend = "mock" if mock else (req.backend or cfg.audit.backend)
        local_cfg.audit.handshake_capture = req.handshake_capture
        validate_config(local_cfg)

        policy = ScopePolicy(
            allow_bssids=list(dict.fromkeys(cfg.safety.allow_bssids + req.allow_bssids)),
            allow_essids=list(dict.fromkeys(cfg.safety.allow_essids + req.allow_essids)),
            deny_bssids=list(dict.fromkeys(cfg.safety.deny_bssids + req.deny_bssids)),
            deny_essids=list(cfg.safety.deny_essids),
            max_duration_s=req.duration_s,
            max_packets_per_target=req.max_packets,
        )
        with state["lock"]:
            snap = state["snapshot"]
        if not snap.aps:
            raise HTTPException(status_code=400, detail="Run a scan first — no access points discovered yet")
        if not policy.has_allowlist:
            raise HTTPException(status_code=400, detail="Select at least one allowlisted BSSID or ESSID")

        adapters = list(req.adapters) or (["mock0", "mock1"] if mock else [i.name for i in list_interfaces()][:1])
        if not adapters:
            raise HTTPException(status_code=400, detail="No wireless adapters available")
        inj = create_backend(local_cfg.audit.backend, realtime_mock=mock)
        store = SessionStore(SessionStore.new_session_id(), directory=local_cfg.session_dir)
        pcap = (
            build_pcap_path(local_cfg.session_dir, store.session_id) if (req.handshake_capture and not mock) else None
        )
        new_session = AuditSession(
            cfg=local_cfg,
            policy=policy,
            snapshot=snap,
            adapters=adapters,
            backend=inj,
            client_mac=req.client_mac,
            mock=mock,
            pcap_path=pcap,
            oui=state["oui"],
            store=store,
        )
        if not new_session.approved:
            store.close()
            raise HTTPException(status_code=400, detail="None of the discovered APs matched your allowlist")

        new_session.add_listener(lambda kind, ev: _threadsafe_broadcast({"type": "event", "data": ev}))
        state["last_doc"] = None
        state["session"] = new_session
        new_session.start_background()
        return {"ok": True, "session_id": new_session.session_id, "targets": [a.bssid for a in new_session.approved]}

    @app.post("/api/audit/stop", dependencies=[Depends(require_auth)])
    async def stop_audit() -> dict[str, Any]:
        session: AuditSession | None = state["session"]
        if session is None or session.status not in {"running", "stopping", "idle"}:
            return {"ok": True, "status": session.status if session else "idle"}
        session.stop()
        return {"ok": True, "status": "stopping"}

    @app.get("/api/sessions", dependencies=[Depends(require_auth)])
    async def sessions_list(limit: int = Query(default=20, ge=1, le=200)) -> dict[str, Any]:
        db = Path(cfg.session_dir) / "jamfi.sqlite3"
        if not db.is_file():
            return {"sessions": []}
        conn = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        try:
            rows = conn.execute(
                "SELECT session_id, kind, started_at, status, summary_json FROM sessions ORDER BY started_at DESC LIMIT ?",
                (limit,),
            ).fetchall()
        finally:
            conn.close()
        items = []
        for sid, kind, started, status, summary in rows:
            try:
                s = json.loads(summary or "{}")
            except json.JSONDecodeError:
                s = {}
            items.append(
                {
                    "session_id": sid,
                    "kind": kind,
                    "started_at": started,
                    "status": status,
                    "mock": s.get("mock", False),
                    "packets": s.get("total_packets_sent", 0),
                    "results": [
                        {"bssid": r.get("bssid"), "essid": r.get("essid"), "verdict": r.get("verdict")}
                        for r in s.get("results", [])
                    ],
                }
            )
        return {"sessions": items}

    def _resolve_report_doc(session_id: str | None) -> dict[str, Any]:
        if session_id:
            if not SESSION_ID_RE.match(session_id):
                raise HTTPException(status_code=400, detail="Invalid session_id")
            path = Path(cfg.session_dir) / f"{session_id}.jsonl"
            if not path.is_file():
                raise HTTPException(status_code=404, detail="Session not found")
            try:
                return SessionStore.load_final_summary(path)
            except ValueError as exc:
                raise HTTPException(status_code=404, detail=str(exc)) from exc
        session: AuditSession | None = state["session"]
        if session is not None:
            return session.preview_doc()
        if state["last_doc"] is not None:
            return state["last_doc"]
        return {
            "session_id": "passive-recon",
            "started_at": _snapshot_dict().get("timestamp"),
            "status": "passive",
            "mock": mock,
            "allowlist": [],
            "snapshot": _snapshot_dict(),
            "results": [],
        }

    @app.get("/api/report", dependencies=[Depends(require_auth)])
    async def download_report(
        fmt: str = Query(default="html", pattern="^(html|markdown|md|json|csv)$"),
        session_id: str | None = None,
        download: bool = False,
    ) -> Response:
        doc = _resolve_report_doc(session_id)
        norm = "markdown" if fmt == "md" else fmt
        content = render_report(doc, norm)
        media = {
            "html": "text/html; charset=utf-8",
            "markdown": "text/markdown; charset=utf-8",
            "json": "application/json; charset=utf-8",
            "csv": "text/csv; charset=utf-8",
        }[norm]
        ext = {"markdown": "md"}.get(norm, norm)
        sid = re.sub(r"[^A-Za-z0-9_-]", "_", str(doc.get("session_id", "session")))[:60]
        headers = {}
        if download or norm != "html":
            headers["Content-Disposition"] = f'attachment; filename="jamfi-{sid}.{ext}"'
        return Response(content=content, media_type=media, headers=headers)

    @app.websocket("/ws")
    async def websocket_endpoint(ws: WebSocket) -> None:
        if not state["anonymous"]:
            supplied = ws.query_params.get("token") or ""
            auth = ws.headers.get("Authorization", "")
            if not supplied and auth.startswith("Bearer "):
                supplied = auth[7:].strip()
            if not supplied or not secrets.compare_digest(supplied, state["token"]):
                await ws.close(code=4401, reason="Unauthorized")
                return
        await ws.accept()
        q: asyncio.Queue[dict[str, Any]] = asyncio.Queue(maxsize=200)
        state["ws_queues"].add(q)
        await ws.send_json(
            {
                "type": "hello",
                "data": {
                    "version": __version__,
                    "mock": mock,
                    "snapshot": _snapshot_dict(),
                    "session": _session_state(),
                    "scan_running": state["scan_running"],
                    "scan_error": state["scan_error"],
                    "ambient_live": state["ambient_live"],
                },
            }
        )

        async def _pump() -> None:
            while True:
                msg = await q.get()
                await ws.send_json(msg)

        pump = asyncio.create_task(_pump())
        try:
            while True:
                raw = await ws.receive_text()
                if raw == "ping":
                    await ws.send_json({"type": "pong", "ts": time.time()})
        except WebSocketDisconnect:
            pass
        except Exception:  # noqa: BLE001
            pass
        finally:
            pump.cancel()
            state["ws_queues"].discard(q)

    return app
