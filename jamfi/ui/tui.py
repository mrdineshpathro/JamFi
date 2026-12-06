"""Optional fullscreen Textual TUI (`jamfi scan --tui` / `jamfi audit --tui`).

Keys:
  /       focus filter          s       cycle sort (power -> clients -> channel -> essid)
  space   toggle BSSID in allowlist scope
  enter   show clients of highlighted AP in detail pane
  a       start / stop allowlisted audit (requires authorization confirmation screen)
  r       refresh scan (mock/live)    q   quit
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from jamfi.capture.models import ScanSnapshot
from jamfi.ui.live import build_clients_table


def run_tui(
    *,
    get_snapshot: Callable[[], ScanSnapshot],
    get_state: Callable[[], dict[str, Any]],
    on_toggle_target: Callable[[str], set[str]],
    on_start_stop: Callable[[], str],
    on_rescan: Callable[[], None],
    initial_selected: set[str] | None = None,
    refresh_hz: float = 2.0,
    headless: bool = False,
) -> Any:
    try:
        from textual import events
        from textual.app import App, ComposeResult
        from textual.binding import Binding
        from textual.containers import Horizontal, Vertical
        from textual.widgets import DataTable, Footer, Header, Input, RichLog, Static
    except ImportError as exc:
        raise RuntimeError("Fullscreen TUI requires textual: pip install 'jamfi[tui]'") from exc

    SORTS = ["power", "clients", "channel", "essid"]

    class JamFiTUI(App[None]):
        CSS = """
        #toolbar { height: 3; padding: 0 1; }
        #filter { width: 1fr; }
        #body { height: 1fr; }
        #left { width: 2fr; }
        #right { width: 1fr; border-left: solid $primary; padding: 0 1; }
        #ap_table { height: 1fr; }
        #events { height: 12; border-top: solid $primary; }
        DataTable > .datatable--cursor { background: $primary 30%; }
        """
        BINDINGS = [
            Binding("q", "quit", "Quit"),
            Binding("s", "cycle_sort", "Sort"),
            Binding("space", "toggle_target", "Scope ±"),
            Binding("a", "start_stop", "Audit Start/Stop"),
            Binding("r", "rescan", "Rescan"),
            Binding("slash", "focus_filter", "Filter", key_display="/"),
            Binding("escape", "focus_table", "Back to table", show=False),
        ]

        def __init__(self) -> None:
            super().__init__()
            self.sort_idx = 0
            self.selected: set[str] = set(initial_selected or set())
            self.filter_text = ""
            self.rows_bssid: list[str] = []

        def compose(self) -> ComposeResult:
            yield Header(show_clock=True)
            with Horizontal(id="toolbar"):
                yield Input(placeholder="Filter ESSID / BSSID / vendor… (press /)", id="filter")
            with Horizontal(id="body"):
                with Vertical(id="left"):
                    yield DataTable(id="ap_table", zebra_stripes=True, cursor_type="row")
                    yield RichLog(id="events", markup=True, max_lines=200)
                with Vertical(id="right"):
                    yield Static("Scope & Telemetry", id="telemetry")
                    yield Static("AP Clients", id="clients")
            yield Footer()

        def on_mount(self) -> None:
            self.title = "JamFi 2.0 — Wi-Fi Recon & Resilience"
            tbl = self.query_one("#ap_table", DataTable)
            tbl.add_columns("#", "ESSID", "BSSID", "Band/Ch", "dBm", "Cli", "Security", "PMF", "Verdict")
            self.set_interval(max(0.05, 1.0 / refresh_hz), self.refresh_views)
            self.refresh_views()
            tbl.focus()

        def on_input_changed(self, event: Input.Changed) -> None:
            self.filter_text = event.value.lower().strip()
            self.refresh_views()

        def on_key(self, event: events.Key) -> None:
            if event.key == "enter" and not self.query_one("#filter", Input).has_focus:
                self._show_clients()

        def action_focus_filter(self) -> None:
            self.query_one("#filter", Input).focus()

        def action_focus_table(self) -> None:
            self.query_one("#ap_table", DataTable).focus()

        def action_cycle_sort(self) -> None:
            self.sort_idx = (self.sort_idx + 1) % len(SORTS)
            self.sub_title = f"Sort: {SORTS[self.sort_idx]}"
            self.refresh_views()

        def _current_bssid(self) -> str | None:
            tbl = self.query_one("#ap_table", DataTable)
            row = tbl.cursor_row
            if 0 <= row < len(self.rows_bssid):
                return self.rows_bssid[row]
            return None

        def action_toggle_target(self) -> None:
            bssid = self._current_bssid()
            if bssid:
                self.selected = on_toggle_target(bssid)
                self.refresh_views()

        def action_start_stop(self) -> None:
            msg = on_start_stop()
            self.query_one("#events", RichLog).write(f"[bold cyan]{msg}[/]")

        def action_rescan(self) -> None:
            on_rescan()

        def _show_clients(self) -> None:
            bssid = self._current_bssid()
            snap = get_snapshot()
            if not bssid or bssid not in snap.aps:
                return
            ap = snap.aps[bssid]
            sub = ScanSnapshot(interface=snap.interface)
            sub.aps = {bssid: ap}
            sub.clients = {m: snap.clients[m] for m in ap.client_macs if m in snap.clients}
            sub.link_clients()
            from rich.text import Text

            static = self.query_one("#clients", Static)
            static.update(
                Text(f"{ap.display_essid}: {len(sub.clients)} client(s)\n") + Text.from_markup(_summarize_clients(sub))
            )

        def refresh_views(self) -> None:
            snap = get_snapshot()
            state = get_state()
            sort_key = SORTS[self.sort_idx]
            results = {r["bssid"]: r for r in state.get("results", [])}
            tbl = self.query_one("#ap_table", DataTable)
            prev_cursor = tbl.cursor_row
            tbl.clear()
            self.rows_bssid = []
            for i, ap in enumerate(snap.sorted_aps(sort_key)):
                hay = f"{ap.display_essid} {ap.bssid} {ap.vendor or ''}".lower()
                if self.filter_text and self.filter_text not in hay:
                    continue
                mark = "[✓] " if ap.bssid in self.selected else ""
                res = results.get(ap.bssid, {})
                self.rows_bssid.append(ap.bssid)
                tbl.add_row(
                    str(i),
                    mark + ap.display_essid,
                    ap.bssid,
                    f"{ap.band.value}G/{ap.channel or '?'}",
                    str(ap.power_dbm if ap.power_dbm is not None else "—"),
                    str(len(ap.client_macs)),
                    ap.security.summary() + (" [WPS]" if ap.security.wps else ""),
                    ap.security.pmf.label,
                    res.get("verdict_label", "—"),
                )
            if self.rows_bssid:
                tbl.move_cursor(row=min(max(0, prev_cursor), len(self.rows_bssid) - 1))

            telemetry = self.query_one("#telemetry", Static)
            ad_lines = [
                f"[bold]Status:[/] {state.get('status', 'idle')}  [bold]Mode:[/] {'MOCK' if snap.mock else 'LIVE'}",
                f"[bold]Scope ({len(self.selected)}):[/] {', '.join(sorted(self.selected)) or 'none — press SPACE'}",
                f"[bold]Packets:[/] {state.get('total_packets_sent', 0)}  [bold]Elapsed:[/] {state.get('elapsed_s', 0):.1f}s",
            ]
            for ad in state.get("scheduler", {}).get("adapters", []):
                ad_lines.append(
                    f"• {ad['name']}: ch {ad.get('current_channel') or '?'} · hops {ad.get('hops', 0)} · pkts {ad.get('packets_sent', 0)}"
                )
            ad_lines.append("\n[dim]Press [a] to start/stop audit · [enter] clients[/]")
            telemetry.update("\n".join(ad_lines))

            log = self.query_one("#events", RichLog)
            seen = getattr(self, "_last_event_count", 0)
            events_list = state.get("recent_events", [])
            if len(events_list) < seen:
                seen = 0
            for ev in events_list[seen:]:
                if ev["kind"] != "burst":
                    log.write(
                        f"{ev.get('ts', '')[11:19]} [bold]{ev['kind']}[/] {ev.get('bssid') or ''} {ev.get('client_mac') or ev.get('message') or ev.get('label') or ''}"
                    )
            self._last_event_count = len(events_list)

    def _summarize_clients(sub: ScanSnapshot) -> str:
        if not sub.clients:
            return "No associated clients observed."
        lines = []
        for c in sub.clients.values():
            lines.append(f"[cyan]{c.mac}[/] {c.power_dbm or '?'} dBm · {c.packets} pkts · {c.vendor or ''}")
        return "\n".join(lines)

    _ = build_clients_table  # re-exported helper used by CLI fallback
    app = JamFiTUI()
    if not headless:
        app.run()
    return app
