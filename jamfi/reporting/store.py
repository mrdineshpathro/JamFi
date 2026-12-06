"""Structured session store: append-only JSONL + SQLite index + event hooks/webhooks."""

from __future__ import annotations

import json
import logging
import shlex
import sqlite3
import subprocess
import threading
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

log = logging.getLogger(__name__)

TRIGGERED_EVENTS = {"handshake", "reconnect", "session_finished", "ap_seen"}


def _now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


@dataclass
class HookConfig:
    commands: dict[str, str] = field(default_factory=dict)  # e.g. {"on_handshake": "curl ... {payload}"}
    webhook_url: str = ""
    webhook_events: list[str] = field(default_factory=lambda: ["handshake", "session_finished"])


class SessionStore:
    """Writes every session event to JSONL + SQLite, and fires optional hooks.

    Files are named `sessions/<session_id>.jsonl` and `sessions/jamfi.sqlite3`.
    """

    def __init__(
        self,
        session_id: str,
        *,
        directory: str | Path = "sessions",
        write_sqlite: bool = True,
        hooks: HookConfig | None = None,
    ) -> None:
        self.session_id = session_id
        self.directory = Path(directory)
        self.directory.mkdir(parents=True, exist_ok=True)
        self.jsonl_path = self.directory / f"{session_id}.jsonl"
        self.sqlite_path = self.directory / "jamfi.sqlite3"
        self.hooks = hooks or HookConfig()
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        if write_sqlite:
            self._conn = sqlite3.connect(str(self.sqlite_path), check_same_thread=False)
            self._init_db()

    @staticmethod
    def new_session_id(prefix: str = "audit") -> str:
        ts = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        import secrets

        return f"{prefix}-{ts}-{secrets.token_hex(3)}"

    def _init_db(self) -> None:
        assert self._conn is not None
        with self._lock:
            self._conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS sessions (
                    session_id TEXT PRIMARY KEY,
                    kind TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    finished_at TEXT,
                    status TEXT NOT NULL DEFAULT 'running',
                    summary_json TEXT
                );
                CREATE TABLE IF NOT EXISTS events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    session_id TEXT NOT NULL,
                    ts TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    bssid TEXT,
                    client_mac TEXT,
                    payload_json TEXT NOT NULL
                );
                CREATE INDEX IF NOT EXISTS idx_events_session ON events(session_id, id);
                CREATE INDEX IF NOT EXISTS idx_events_bssid ON events(bssid);
                """
            )
            self._conn.commit()

    def start_session(self, kind: str, meta: dict[str, Any]) -> None:
        self.record("session_started", {"session_kind": kind, **meta})
        if self._conn is not None:
            with self._lock:
                self._conn.execute(
                    "INSERT OR REPLACE INTO sessions (session_id, kind, started_at, status, summary_json) VALUES (?, ?, ?, 'running', ?)",
                    (self.session_id, kind, _now_iso(), json.dumps(meta)),
                )
                self._conn.commit()

    def record(
        self, kind: str, payload: dict[str, Any], *, bssid: str | None = None, client_mac: str | None = None
    ) -> dict[str, Any]:
        entry = {
            "session_id": self.session_id,
            "ts": _now_iso(),
            "kind": kind,
            "bssid": bssid,
            "client_mac": client_mac,
            "payload": payload,
        }
        line = json.dumps(entry, ensure_ascii=False)
        with self._lock:
            with self.jsonl_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")
            if self._conn is not None:
                self._conn.execute(
                    "INSERT INTO events (session_id, ts, kind, bssid, client_mac, payload_json) VALUES (?, ?, ?, ?, ?, ?)",
                    (self.session_id, entry["ts"], kind, bssid, client_mac, json.dumps(payload, ensure_ascii=False)),
                )
                self._conn.commit()
        self._fire_hooks(kind, entry)
        return entry

    def finish_session(self, summary: dict[str, Any], *, status: str = "completed") -> None:
        self.record("session_finished", {"status": status, **summary})
        if self._conn is not None:
            with self._lock:
                self._conn.execute(
                    "UPDATE sessions SET finished_at = ?, status = ?, summary_json = ? WHERE session_id = ?",
                    (_now_iso(), status, json.dumps(summary, ensure_ascii=False), self.session_id),
                )
                self._conn.commit()

    def _fire_hooks(self, kind: str, entry: dict[str, Any]) -> None:
        if kind not in TRIGGERED_EVENTS:
            return
        payload_str = json.dumps(entry, ensure_ascii=False)
        cmd_template = self.hooks.commands.get(f"on_{kind}") or self.hooks.commands.get(kind)
        if cmd_template:
            cmd = cmd_template.replace("{payload}", shlex.quote(payload_str)).replace("{session_id}", self.session_id)
            threading.Thread(target=self._run_hook_cmd, args=(cmd,), daemon=True).start()
        if self.hooks.webhook_url and kind in self.hooks.webhook_events:
            threading.Thread(target=self._post_webhook, args=(payload_str,), daemon=True).start()

    @staticmethod
    def _run_hook_cmd(cmd: str) -> None:
        try:
            subprocess.run(cmd, shell=True, timeout=10.0, capture_output=True, check=False)
        except Exception as exc:  # noqa: BLE001
            log.warning("Hook command failed: %s", exc)

    def _post_webhook(self, payload: str) -> None:
        try:
            req = urllib.request.Request(
                self.hooks.webhook_url,
                data=payload.encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=5.0):  # noqa: S310 - operator-configured webhook
                pass
        except Exception as exc:  # noqa: BLE001
            log.warning("Webhook delivery failed: %s", exc)

    def close(self) -> None:
        if self._conn is not None:
            with self._lock:
                self._conn.close()
                self._conn = None

    @staticmethod
    def read_jsonl(path: str | Path) -> list[dict[str, Any]]:
        entries: list[dict[str, Any]] = []
        with Path(path).open("r", encoding="utf-8") as fh:
            for line in fh:
                line = line.strip()
                if line:
                    try:
                        entries.append(json.loads(line))
                    except json.JSONDecodeError:
                        log.warning("Skipping malformed JSONL line in %s", path)
        return entries

    @classmethod
    def load_final_summary(cls, path: str | Path) -> dict[str, Any]:
        """Reconstruct the final session document (from `session_finished` or last `snapshot` event)."""
        entries = cls.read_jsonl(path)
        for entry in reversed(entries):
            if entry["kind"] == "session_finished":
                doc = dict(entry["payload"])
                doc.setdefault("session_id", entry["session_id"])
                doc["_jsonl_path"] = str(path)
                return doc
        for entry in reversed(entries):
            if entry["kind"] == "snapshot":
                doc = dict(entry["payload"])
                doc.setdefault("session_id", entry["session_id"])
                doc["_jsonl_path"] = str(path)
                return doc
        raise ValueError(f"No session_finished or snapshot record found in {path}")
