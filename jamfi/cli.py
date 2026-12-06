"""JamFi 2.0 command-line interface (Typer + Rich)."""

from __future__ import annotations

import json
import logging
import signal
import sqlite3
import sys
from pathlib import Path
from types import FrameType
from typing import Annotated, Any

import typer
from rich.console import Console
from rich.live import Live
from rich.panel import Panel
from rich.table import Table

from jamfi import __version__
from jamfi.capture.airodump import AirodumpRunner, load_scan_files
from jamfi.capture.mock import MockScanner
from jamfi.capture.models import Band, ScanSnapshot
from jamfi.capture.oui import OUILookup
from jamfi.capture.sniffer import LiveObserver
from jamfi.config import (
    DEFAULT_TOML_TEMPLATE,
    AppConfig,
    ConfigError,
    load_config,
    validate_config,
)
from jamfi.engine.actions import create_backend
from jamfi.engine.session import AuditSession, build_pcap_path
from jamfi.reporting.report import render_report, write_report
from jamfi.reporting.store import HookConfig, SessionStore
from jamfi.safety.policy import ScopePolicy, confirm_authorization
from jamfi.system.interfaces import list_interfaces
from jamfi.system.monitor import MonitorSession
from jamfi.system.preflight import run_preflight
from jamfi.system.privileges import require_wireless_privileges
from jamfi.system.process import interruptible_sleep
from jamfi.ui.live import (
    build_ap_table,
    build_audit_dashboard,
    build_clients_table,
    print_banner,
    security_badge,
    verdict_badge,
)

console = Console()
err_console = Console(stderr=True)

app = typer.Typer(
    name="jamfi",
    help="JamFi 2.0 — Authorized Wi-Fi reconnaissance & deauthentication-resilience auditing suite.",
    no_args_is_help=False,
    invoke_without_command=True,
    add_completion=False,
    rich_markup_mode="rich",
)


class _State:
    config_path: str | None = None
    profile: str | None = None
    mock: bool = False
    show_banner: bool = True


_state = _State()


def _add_cols(tbl: Table, *names: str) -> Table:
    for name in names:
        tbl.add_column(name)
    return tbl


def _cfg() -> AppConfig:
    cfg = load_config(_state.config_path, profile=_state.profile)
    cfg.ui.show_banner = cfg.ui.show_banner and _state.show_banner
    return cfg


def _oui(cfg: AppConfig) -> OUILookup:
    return OUILookup.from_file(cfg.oui_file)


def _select_interface(requested: str | None, *, mock: bool) -> str:
    if mock:
        return requested or "mock0"
    if requested:
        return requested
    ifaces = list_interfaces()
    if not ifaces:
        err_console.print("[bold red]No wireless interfaces found.[/] Run `sudo jamfi check` for diagnostics.")
        raise typer.Exit(1)
    if len(ifaces) == 1:
        console.print(f"[*] Auto-selected interface: [bold cyan]{ifaces[0].name}[/]")
        return ifaces[0].name
    if not sys.stdin.isatty():
        err_console.print(
            "[red]Multiple interfaces present; pass -i/--interface:[/] " + ", ".join(i.name for i in ifaces)
        )
        raise typer.Exit(1)
    tbl = Table(title="Wireless Interfaces", header_style="bold cyan")
    _add_cols(tbl, "#", "Name", "Mode", "Driver", "Bands", "Monitor?")
    for idx, i in enumerate(ifaces):
        bands = ", ".join(b.label for b in i.caps.supported_bands) if i.caps else "?"
        tbl.add_row(
            str(idx),
            i.name,
            i.mode,
            (i.caps.driver if i.caps else None) or "?",
            bands,
            "✓" if i.supports_monitor else "✗",
        )
    console.print(tbl)
    choice = typer.prompt("Select interface index", type=int)
    if not (0 <= choice < len(ifaces)):
        err_console.print("[red]Invalid interface index.[/]")
        raise typer.Exit(1)
    return ifaces[choice].name


def _perform_scan(
    cfg: AppConfig,
    *,
    interface: str | None,
    band: str | None,
    duration: float | None,
    mock: bool,
    fixture: str | None = None,
    live_enrich: bool = False,
    kill_interfering: bool = False,
) -> ScanSnapshot:
    oui = _oui(cfg)
    if mock:
        scanner = MockScanner(fixture, oui=oui)
        iface = interface or "mock0"
        snap = scanner.scan(interface=f"{iface}mon" if not iface.endswith("mon") else iface, band=band or cfg.scan.band)
        if live_enrich:
            # Simulate progressive radio refreshes so live UI updates in demo mode
            steps = max(1, min(5, int(duration or 3)))
            for _ in range(steps - 1):
                interruptible_sleep(min(0.4, (duration or 1.0) / steps))
                snap = scanner.scan(snap.interface, band=band or cfg.scan.band, previous=snap)
        return snap

    require_wireless_privileges()
    iface = _select_interface(interface, mock=False)
    dur = duration if duration is not None else cfg.scan.duration
    with MonitorSession(iface, kill_interfering=kill_interfering) as mon:
        observer = LiveObserver(mon, oui=oui) if live_enrich else None
        if observer:
            observer.start()
        try:
            snap = AirodumpRunner(oui).scan(mon, dur, band=band or cfg.scan.band)
            if observer:
                observer.apply_to_snapshot(snap)
        finally:
            if observer:
                observer.stop()
        return snap


def _filter_snapshot(
    snap: ScanSnapshot, query: str | None, security: str | None, min_signal: int | None, band: str | None
) -> ScanSnapshot:
    out = ScanSnapshot(interface=snap.interface, timestamp=snap.timestamp, mock=snap.mock)
    q = (query or "").lower().strip()
    sec_filter = (security or "").lower().strip()
    band_filter = (band or "all").lower().strip()
    for bssid, ap in snap.aps.items():
        if q and q not in f"{ap.display_essid} {ap.bssid} {ap.vendor or ''}".lower():
            continue
        if min_signal is not None and (ap.power_dbm is None or ap.power_dbm < min_signal):
            continue
        if band_filter in {"2.4", "5", "6"}:
            wanted = {"2.4": Band.GHZ_2_4, "5": Band.GHZ_5, "6": Band.GHZ_6}[band_filter]
            if ap.band != wanted:
                continue
        st = ap.security.security.value.lower()
        if sec_filter:
            if sec_filter == "open" and not ap.security.is_open:
                continue
            if sec_filter == "wpa2" and "WPA2" not in ap.security.security.value:
                continue
            if sec_filter == "wpa3" and "WPA3" not in ap.security.security.value:
                continue
            if sec_filter == "pmf-missing" and ap.security.pmf.value not in {"disabled", "unknown"}:
                continue
            if sec_filter not in {"open", "wpa2", "wpa3", "pmf-missing"} and sec_filter not in st:
                continue
        out.aps[bssid] = ap
    out.clients = dict(snap.clients)
    out.link_clients()
    return out


def _build_policy(
    cfg: AppConfig,
    allow_bssid: list[str] | None,
    allow_essid: list[str] | None,
    deny_bssid: list[str] | None,
    deny_essid: list[str] | None,
    duration: float | None,
    max_packets: int | None,
) -> ScopePolicy:
    return ScopePolicy(
        allow_bssids=list(dict.fromkeys(cfg.safety.allow_bssids + list(allow_bssid or []))),
        allow_essids=list(dict.fromkeys(cfg.safety.allow_essids + list(allow_essid or []))),
        deny_bssids=list(dict.fromkeys(cfg.safety.deny_bssids + list(deny_bssid or []))),
        deny_essids=list(dict.fromkeys(cfg.safety.deny_essids + list(deny_essid or []))),
        max_duration_s=duration if duration is not None else cfg.audit.max_duration,
        max_packets_per_target=max_packets if max_packets is not None else cfg.audit.max_packets_per_target,
    )


@app.callback()
def main_callback(
    ctx: typer.Context,
    config: Annotated[
        str | None, typer.Option("--config", "-c", help="Path to jamfi.toml (or legacy config.ini)")
    ] = None,
    profile: Annotated[
        str | None, typer.Option("--profile", "-p", help="Config profile name from [profiles.*]")
    ] = None,
    mock: Annotated[
        bool, typer.Option("--mock", help="Hardware-free simulation mode (no root or Wi-Fi needed)")
    ] = False,
    banner: Annotated[bool, typer.Option("--banner/--no-banner", help="Show/hide startup banner")] = True,
    verbose: Annotated[bool, typer.Option("--verbose", "-v", help="Enable debug logging")] = False,
    version: Annotated[
        bool | None, typer.Option("--version", callback=None, is_eager=True, help="Show version and exit")
    ] = None,
) -> None:
    if version:
        console.print(f"JamFi {__version__}")
        raise typer.Exit(0)
    logging.basicConfig(
        level=logging.DEBUG if verbose else logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
        filename="wifi_jammer.log" if not mock else None,
    )
    _state.config_path = config
    _state.profile = profile
    _state.mock = mock
    _state.show_banner = banner
    if ctx.invoked_subcommand is None:
        try:
            _wizard()
        except (ConfigError, ValueError) as exc:
            err_console.print(f"[bold red]Error:[/] {exc}")
            raise typer.Exit(2) from exc


@app.command()
def init(
    path: Annotated[Path, typer.Argument(help="Destination config path")] = Path("jamfi.toml"),
    force: Annotated[bool, typer.Option("--force", help="Overwrite existing file")] = False,
) -> None:
    """Write a documented jamfi.toml configuration template (with profiles)."""
    if path.exists() and not force:
        err_console.print(f"[yellow]{path} already exists.[/] Use --force to overwrite.")
        raise typer.Exit(1)
    path.write_text(DEFAULT_TOML_TEMPLATE, encoding="utf-8")
    console.print(f"[green]✓[/] Wrote configuration template to [bold]{path}[/]")


@app.command()
def check(
    inject_test: Annotated[
        str | None, typer.Option("--inject-test", help="Run aireplay-ng --test on a monitor interface")
    ] = None,
    as_json: Annotated[bool, typer.Option("--json", help="Emit machine-readable JSON")] = False,
) -> None:
    """Preflight diagnostics: privileges, tools, PHY bands, monitor/injection support, conflicts."""
    report = run_preflight(injection_test_iface=None if _state.mock else inject_test)
    if _state.mock:
        report.checks.insert(
            0,
            report.checks[0].__class__("Mode", True, "MOCK simulation (hardware checks informational)", required=False),
        )
        for c in report.checks:
            c.required = False
    if as_json:
        console.print_json(json.dumps(report.to_dict()))
        raise typer.Exit(0 if report.ok else 1)

    tbl = Table(title="JamFi Preflight Diagnostics", header_style="bold cyan", expand=True)
    _add_cols(tbl, "Check", "Status", "Detail")
    for c in report.checks:
        status = "[bold green]PASS[/]" if c.ok else ("[yellow]WARN[/]" if not c.required else "[bold red]FAIL[/]")
        detail = c.detail + (f"\n[dim]↳ {c.hint}[/]" if (not c.ok and c.hint) else "")
        tbl.add_row(c.name, status, detail)
    console.print(tbl)
    if report.interfaces:
        itbl = Table(title="Wireless Interfaces & PHY Capabilities", header_style="bold magenta")
        _add_cols(itbl, "Interface", "Mode", "Driver", "Bands", "Monitor", "Channels (2.4 / 5 / 6)")
        for i in report.interfaces:
            ch = i.get("channels", {})
            ch_summary = " / ".join(str(len(ch.get(k, []))) for k in ("2.4", "5", "6"))
            itbl.add_row(
                str(i["name"]),
                str(i["mode"]),
                str(i.get("driver") or "?"),
                ", ".join(i.get("bands", [])) or "?",
                "✓" if i.get("supports_monitor") else "✗",
                ch_summary,
            )
        console.print(itbl)
    if not report.ok:
        raise typer.Exit(1)


@app.command()
def scan(
    interface: Annotated[str | None, typer.Option("--interface", "-i", help="Wireless interface")] = None,
    band: Annotated[str | None, typer.Option("--band", "-b", help="all | 2.4 | 5 | 6")] = None,
    duration: Annotated[float | None, typer.Option("--duration", "-d", help="Scan duration in seconds")] = None,
    sort_by: Annotated[str | None, typer.Option("--sort-by", help="power | clients | channel | essid")] = None,
    query: Annotated[
        str | None, typer.Option("--filter", "-f", help="Filter by ESSID, BSSID, or vendor substring")
    ] = None,
    security: Annotated[str | None, typer.Option("--security", help="open | wep | wpa2 | wpa3 | pmf-missing")] = None,
    min_signal: Annotated[int | None, typer.Option("--min-signal", help="Minimum dBm (e.g. -75)")] = None,
    show_clients: Annotated[bool, typer.Option("--clients", help="Also display station/client table")] = False,
    live: Annotated[bool, typer.Option("--live", help="Live refreshing view with Scapy RSN/PMF enrichment")] = False,
    tui: Annotated[bool, typer.Option("--tui", help="Fullscreen keyboard-driven Textual explorer")] = False,
    as_json: Annotated[bool, typer.Option("--json", help="Output JSON")] = False,
    as_csv: Annotated[bool, typer.Option("--csv", help="Output CSV")] = False,
    out: Annotated[str | None, typer.Option("--out", "-o", help="Save output to file (.json/.csv)")] = None,
    from_file: Annotated[
        str | None, typer.Option("--from-file", help="Parse an existing airodump CSV instead of scanning")
    ] = None,
    fixture: Annotated[str | None, typer.Option("--mock-fixture", help="Custom airodump CSV for --mock mode")] = None,
) -> None:
    """Discover nearby APs across 2.4/5/6 GHz with client mapping, vendors & PMF badges."""
    try:
        cfg = _cfg()
        if cfg.ui.show_banner and not (as_json or as_csv or live or tui):
            print_banner(console)
        if from_file:
            snap = load_scan_files(from_file, interface=interface or "file", oui=_oui(cfg))
        else:
            snap = _perform_scan(
                cfg,
                interface=interface,
                band=band,
                duration=duration,
                mock=_state.mock,
                fixture=fixture,
                live_enrich=live,
            )
        sort_key = sort_by or cfg.scan.sort_by

        if tui:
            selected: set[str] = set()
            holder = {"snap": snap}

            def toggle(bssid: str) -> set[str]:
                selected.symmetric_difference_update({bssid})
                return set(selected)

            def start_stop() -> str:
                return "Use `jamfi audit` for active resilience testing (TUI explorer is passive)."

            def rescan() -> None:
                holder["snap"] = _perform_scan(
                    cfg, interface=interface, band=band, duration=duration, mock=_state.mock, fixture=fixture
                )

            from jamfi.ui.tui import run_tui

            run_tui(
                get_snapshot=lambda: holder["snap"],
                get_state=lambda: {"status": "passive", "recent_events": []},
                on_toggle_target=toggle,
                on_start_stop=start_stop,
                on_rescan=rescan,
                refresh_hz=cfg.ui.refresh_hz,
            )
            return

        filtered = _filter_snapshot(snap, query, security, min_signal, band)
        if live and not (as_json or as_csv):
            with Live(build_ap_table(filtered, sort_by=sort_key), console=console, refresh_per_second=4) as lv:
                if _state.mock and not from_file:
                    scanner = MockScanner(fixture, oui=_oui(cfg))
                    steps = max(2, int(duration or 6))
                    for _ in range(steps):
                        interruptible_sleep(0.5)
                        snap = scanner.scan(snap.interface, band=band or cfg.scan.band, previous=snap)
                        filtered = _filter_snapshot(snap, query, security, min_signal, band)
                        lv.update(build_ap_table(filtered, sort_by=sort_key))
                else:
                    interruptible_sleep(duration or 2.0)
            if show_clients:
                console.print(build_clients_table(filtered))
        elif as_json:
            console.print_json(json.dumps(filtered.to_dict()))
        elif as_csv:
            console.print(render_report({"snapshot": filtered.to_dict(), "results": []}, "csv"), end="")
        else:
            console.print(build_ap_table(filtered, sort_by=sort_key))
            if show_clients:
                console.print(build_clients_table(filtered))
            if not filtered.aps:
                console.print("[yellow]No networks matched the current filters.[/]")

        if out:
            out_path = Path(out)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            if out.endswith(".csv"):
                out_path.write_text(
                    render_report({"snapshot": filtered.to_dict(), "results": []}, "csv"), encoding="utf-8"
                )
            else:
                out_path.write_text(json.dumps(filtered.to_dict(), indent=2), encoding="utf-8")
            if not (as_json or as_csv):
                console.print(f"[green]✓[/] Saved scan to [bold]{out}[/]")
    except (ConfigError, PermissionError, RuntimeError, ValueError) as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(1) from exc


@app.command()
def audit(
    interfaces: Annotated[
        list[str] | None, typer.Option("--interface", "-i", help="Adapter(s); repeat -i for multi-adapter")
    ] = None,
    allow_bssid: Annotated[list[str] | None, typer.Option("--allow-bssid", help="Authorize BSSID (repeatable)")] = None,
    allow_essid: Annotated[
        list[str] | None, typer.Option("--allow-essid", help="Authorize ESSID/glob (repeatable)")
    ] = None,
    deny_bssid: Annotated[list[str] | None, typer.Option("--deny-bssid", help="Hard-block BSSID (repeatable)")] = None,
    deny_essid: Annotated[
        list[str] | None, typer.Option("--deny-essid", help="Hard-block ESSID/glob (repeatable)")
    ] = None,
    client: Annotated[str | None, typer.Option("--client", help="Target a specific associated client MAC")] = None,
    duration: Annotated[float | None, typer.Option("--duration", "-d", help="Hard session ceiling in seconds")] = None,
    max_packets: Annotated[int | None, typer.Option("--max-packets", help="Hard packet ceiling per target")] = None,
    backend: Annotated[str | None, typer.Option("--backend", help="aireplay | scapy | mock")] = None,
    frame_type: Annotated[str | None, typer.Option("--frame-type", help="deauth | disassoc")] = None,
    burst_packets: Annotated[int | None, typer.Option("--burst-packets", help="Frames per burst")] = None,
    dwell_ms: Annotated[int | None, typer.Option("--dwell-ms", help="Base channel dwell in ms")] = None,
    handshake_capture: Annotated[
        bool, typer.Option("--handshake-capture", help="Save scoped PCAP & validate 4-way handshakes")
    ] = False,
    yes: Annotated[
        bool, typer.Option("--yes-i-am-authorized", "-y", help="Confirm ownership / written authorization")
    ] = False,
    dry_run: Annotated[
        bool, typer.Option("--dry-run", help="Plan & verify scope without touching interfaces or sending frames")
    ] = False,
    kill_interfering: Annotated[
        bool, typer.Option("--kill-interfering", help="Run airmon-ng check kill (disconnects managed Wi-Fi)")
    ] = False,
    scan_json: Annotated[
        str | None, typer.Option("--from-scan", help="Reuse a saved scan .json or airodump .csv")
    ] = None,
    tui: Annotated[bool, typer.Option("--tui", help="Use fullscreen Textual view during audit")] = False,
    report_fmt: Annotated[
        str | None, typer.Option("--report", help="Generate report: html | markdown | json | csv")
    ] = None,
    report_out: Annotated[str | None, typer.Option("--report-out", help="Report destination path")] = None,
    webhook: Annotated[str, typer.Option("--webhook", help="POST handshake/session_finished events to URL")] = "",
) -> None:
    """Run an allowlist-scoped deauthentication-resilience test with reconnect verification."""
    try:
        cfg = _cfg()
        if backend:
            cfg.audit.backend = backend
        if frame_type:
            cfg.audit.frame_type = frame_type
        if burst_packets:
            cfg.audit.burst_packets = burst_packets
        if dwell_ms:
            cfg.audit.dwell_ms = dwell_ms
        if handshake_capture:
            cfg.audit.handshake_capture = True
        validate_config(cfg)

        if cfg.ui.show_banner and not tui:
            print_banner(console)

        if scan_json:
            p = Path(scan_json)
            if p.suffix.lower() == ".csv":
                snap = load_scan_files(p, oui=_oui(cfg))
            else:
                snap = ScanSnapshot.from_dict(json.loads(p.read_text(encoding="utf-8")))
        else:
            snap = _perform_scan(
                cfg,
                interface=(interfaces[0] if interfaces else None),
                band=cfg.scan.band,
                duration=None if _state.mock else cfg.scan.duration,
                mock=_state.mock,
            )

        policy = _build_policy(cfg, allow_bssid, allow_essid, deny_bssid, deny_essid, duration, max_packets)
        approved, decisions = policy.partition(snap.aps.values(), client_mac=client)

        scope_tbl = Table(title="Authorization Scope Evaluation", header_style="bold cyan", expand=True)
        _add_cols(scope_tbl, "Status", "Network", "Security / PMF", "Reason & Warnings")
        for dec in decisions:
            if not dec.allowed and not policy.has_allowlist:
                continue
            denied_by_essid = bool(policy.deny_essids and dec.target.essid and "denylist" in dec.reason)
            if not dec.allowed and dec.target.bssid not in policy.deny_bssids and not denied_by_essid:
                continue
            status = "[bold green]IN SCOPE[/]" if dec.allowed else "[bold red]BLOCKED[/]"
            sec = security_badge(dec.target.security)
            sec.append(" · ")
            from jamfi.ui.live import pmf_badge

            sec.append_text(pmf_badge(dec.target.security.pmf))
            reason = dec.reason + ("\n[yellow]⚠ " + "\n⚠ ".join(dec.warnings) + "[/]" if dec.warnings else "")
            scope_tbl.add_row(status, f"{dec.target.display_essid}\n[dim]{dec.target.bssid}[/]", sec, reason)
        console.print(scope_tbl)

        if not approved:
            err_console.print(
                "[bold red]Refusing to run:[/] no allowlisted targets matched. "
                "Pass --allow-bssid <MAC> or --allow-essid <NAME> for networks you are authorized to test."
            )
            raise typer.Exit(2)

        if not confirm_authorization(
            approved,
            assume_yes=yes,
            interactive=sys.stdin.isatty() and cfg.safety.require_confirmation and not tui,
        ):
            err_console.print("[yellow]Aborted:[/] authorization not confirmed (use --yes-i-am-authorized in scripts).")
            raise typer.Exit(1)

        if not _state.mock and not dry_run:
            require_wireless_privileges()
        adapters = list(interfaces or ([] if _state.mock else []))
        if not adapters:
            adapters = (
                ["mock0", "mock1"]
                if _state.mock and len(approved) > 1
                else ["mock0"]
                if _state.mock
                else [_select_interface(None, mock=False)]
            )

        backend_name = "mock" if (_state.mock or dry_run) else cfg.audit.backend
        inj = create_backend(backend_name, realtime_mock=_state.mock)
        store = SessionStore(
            SessionStore.new_session_id(), directory=cfg.session_dir, hooks=HookConfig(webhook_url=webhook)
        )

        pcap = (
            build_pcap_path(cfg.session_dir, store.session_id)
            if (cfg.audit.handshake_capture and not _state.mock and not dry_run)
            else None
        )
        session = AuditSession(
            cfg=cfg,
            policy=policy,
            snapshot=snap,
            adapters=adapters,
            backend=inj,
            client_mac=client,
            mock=_state.mock,
            dry_run=dry_run,
            kill_interfering=kill_interfering,
            pcap_path=pcap,
            oui=_oui(cfg),
            store=store,
        )

        prev_int = signal.getsignal(signal.SIGINT)
        prev_term = signal.getsignal(signal.SIGTERM)

        def _stop_handler(signum: int, frame: FrameType | None) -> None:
            session.stop()

        signal.signal(signal.SIGINT, _stop_handler)
        signal.signal(signal.SIGTERM, _stop_handler)
        try:
            if tui:
                selected = {a.bssid for a in approved}
                from jamfi.ui.tui import run_tui

                run_tui(
                    get_snapshot=lambda: session.snapshot,
                    get_state=session.state,
                    on_toggle_target=lambda b: selected,
                    on_start_stop=lambda: (
                        "Stopping…" if session._thread and session._thread.is_alive() else _bg_start(session)
                    ),
                    on_rescan=lambda: None,
                    initial_selected=selected,
                    refresh_hz=cfg.ui.refresh_hz,
                )
                session.stop()
                session.join(timeout=5.0)
                doc = session.final_doc or session._finalize()
            else:
                session.start_background()
                with Live(
                    build_audit_dashboard(snap, session.state(), sort_by=cfg.scan.sort_by),
                    console=console,
                    refresh_per_second=cfg.ui.refresh_hz,
                ) as lv:
                    while session._thread is not None and session._thread.is_alive():
                        lv.update(build_audit_dashboard(snap, session.state(), sort_by=cfg.scan.sort_by))
                        session.join(timeout=0.25)
                    lv.update(build_audit_dashboard(snap, session.state(), sort_by=cfg.scan.sort_by))
                doc = session.final_doc or session._finalize()
        finally:
            signal.signal(signal.SIGINT, prev_int)
            signal.signal(signal.SIGTERM, prev_term)

        _print_results_summary(doc)
        console.print(f"[dim]Session log: {store.jsonl_path}[/]")
        if report_fmt:
            ext = {"markdown": "md"}.get(report_fmt, report_fmt)
            dest = report_out or str(Path(cfg.report_dir) / f"{session.session_id}.{ext}")
            write_report(doc, report_fmt, dest)
            console.print(f"[green]✓[/] {report_fmt.upper()} report written to [bold]{dest}[/]")
        if doc["status"] == "error":
            raise typer.Exit(1)
    except (ConfigError, PermissionError, ValueError) as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2) from exc


def _bg_start(session: AuditSession) -> str:
    session.start_background()
    return f"Started {session.session_id}"


def _print_results_summary(doc: dict[str, Any]) -> None:
    tbl = Table(title=f"Resilience Verdicts · {doc.get('session_id')} ({doc.get('status')})", header_style="bold cyan")
    _add_cols(tbl, "Network", "Verdict", "Pkts", "Reconnects", "Avg Reconnect", "Handshake", "Notes")
    for r in doc.get("results", []):
        tbl.add_row(
            f"{r.get('essid') or '<hidden>'}\n[dim]{r.get('bssid')}[/]",
            verdict_badge(r.get("verdict", ""), r.get("verdict_label")),
            str(r.get("packets_sent", 0)),
            str(r.get("reconnect_count", 0)),
            f"{r['mean_reconnect_s']}s" if r.get("mean_reconnect_s") is not None else "—",
            "✓ " + ",".join(c[-8:] for c in r.get("handshake_clients", [])) if r.get("handshake_clients") else "—",
            " ".join(r.get("notes", [])),
        )
    if doc.get("results"):
        console.print(tbl)


@app.command()
def report(
    session_file: Annotated[Path, typer.Argument(help="Path to session .jsonl file (or scan .json)")],
    fmt: Annotated[str, typer.Option("--format", "-f", help="html | markdown | json | csv")] = "html",
    out: Annotated[str | None, typer.Option("--out", "-o", help="Output file (prints to stdout if omitted)")] = None,
) -> None:
    """Generate an HTML, Markdown, JSON, or CSV audit report from a recorded session."""
    try:
        if session_file.suffix.lower() == ".jsonl":
            doc = SessionStore.load_final_summary(session_file)
        else:
            data = json.loads(session_file.read_text(encoding="utf-8"))
            doc = data if "snapshot" in data else {"snapshot": data, "results": [], "session_id": session_file.stem}
        content = render_report(doc, fmt)
        if out:
            write_report(doc, fmt, out)
            console.print(f"[green]✓[/] Report written to [bold]{out}[/]")
        else:
            console.print(content, end="" if fmt != "html" else "\n")
    except (OSError, ValueError) as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(1) from exc


@app.command(name="sessions")
def list_sessions(
    directory: Annotated[Path, typer.Option("--dir", help="Sessions directory")] = Path("sessions"),
    limit: Annotated[int, typer.Option("--limit", "-n")] = 20,
) -> None:
    """List recorded sessions from the local SQLite index."""
    db = directory / "jamfi.sqlite3"
    if not db.is_file():
        console.print(f"[yellow]No session database at {db}.[/]")
        raise typer.Exit(0)
    conn = sqlite3.connect(db)
    rows = conn.execute(
        "SELECT session_id, kind, started_at, finished_at, status, summary_json FROM sessions ORDER BY started_at DESC LIMIT ?",
        (limit,),
    ).fetchall()
    conn.close()
    tbl = Table(title=f"Recorded Sessions ({directory})", header_style="bold cyan")
    _add_cols(tbl, "Session ID", "Kind", "Started (UTC)", "Status", "Packets / APs")
    for sid, kind, started, _finished, status, summary in rows:
        try:
            s = json.loads(summary or "{}")
        except json.JSONDecodeError:
            s = {}
        info = str(s.get("total_packets_sent", s.get("snapshot", {}).get("ap_count", "—")))
        tbl.add_row(sid, kind, started, status, info)
    console.print(tbl)


@app.command()
def web(
    host: Annotated[str | None, typer.Option("--host", help="Bind host (default from config: 127.0.0.1)")] = None,
    port: Annotated[int | None, typer.Option("--port", help="Bind port (default: 8765)")] = None,
    anonymous_mock: Annotated[
        bool,
        typer.Option("--allow-anonymous-mock", help="Disable token login ONLY in --mock demo mode"),
    ] = False,
) -> None:
    """Launch the local live Web Dashboard (FastAPI + WebSockets)."""
    try:
        import uvicorn
    except ImportError as exc:
        err_console.print("[bold red]Web extras missing:[/] pip install 'jamfi[web]'")
        raise typer.Exit(1) from exc
    try:
        cfg = _cfg()
        bind_host = host or ("0.0.0.0" if _state.mock and anonymous_mock else cfg.web.host)
        bind_port = port or cfg.web.port
        from jamfi.web.app import create_app

        application = create_app(
            cfg=cfg,
            mock=_state.mock,
            token=cfg.web.token or None,
            allow_anonymous_mock=anonymous_mock and _state.mock,
        )
        token_note = (
            "anonymous demo (MOCK ONLY — no radios touched)"
            if application.state.anonymous
            else f"token: [bold yellow]{application.state.token}[/]"
        )
        console.print(
            Panel(
                f"Dashboard: [bold cyan]http://{bind_host}:{bind_port}/[/]\nAuth: {token_note}\nMode: {'SIMULATION' if _state.mock else 'LIVE RADIO'}",
                title="JamFi Web Dashboard",
                border_style="cyan",
            )
        )
        uvicorn.run(application, host=bind_host, port=bind_port, log_level="info")
    except ConfigError as exc:
        err_console.print(f"[bold red]Error:[/] {exc}")
        raise typer.Exit(2) from exc


def _wizard() -> None:
    """Guided interactive flow (upgrades v1.0's default behavior with safe scope selection)."""
    cfg = _cfg()
    if cfg.ui.show_banner:
        print_banner(console, animate=False)
    mode = "[bold yellow]SIMULATION (--mock)[/]" if _state.mock else "[bold green]LIVE RADIO[/]"
    console.print(
        Panel(
            f"Mode: {mode}\n1. Discover APs & clients\n2. Explicitly select YOUR authorized targets\n3. Verify deauth resilience & export report",
            title="Guided Audit",
        )
    )
    snap = _perform_scan(cfg, interface=None, band=None, duration=None if _state.mock else None, mock=_state.mock)
    console.print(build_ap_table(snap, sort_by=cfg.scan.sort_by))
    console.print(build_clients_table(snap))
    if not snap.aps:
        console.print("[yellow]No networks found.[/]")
        return
    if not sys.stdin.isatty():
        console.print("[dim]Non-interactive shell: use `jamfi scan` or `jamfi audit --allow-bssid ...`[/]")
        return
    raw = typer.prompt(
        "\nEnter comma-separated indices of networks YOU ARE AUTHORIZED to test (empty = passive exit)", default=""
    )
    if not raw.strip():
        console.print("[dim]Passive recon complete. No frames transmitted.[/]")
        return
    ordered = snap.sorted_aps(cfg.scan.sort_by)
    bssids: list[str] = []
    for token in raw.split(","):
        idx = int(token.strip())
        if not (0 <= idx < len(ordered)):
            raise ValueError(f"Index {idx} out of range")
        bssids.append(ordered[idx].bssid)
    audit(
        interfaces=None,
        allow_bssid=bssids,
        allow_essid=[],
        deny_bssid=[],
        deny_essid=[],
        client=None,
        duration=None,
        max_packets=None,
        backend=None,
        frame_type=None,
        burst_packets=None,
        dwell_ms=None,
        handshake_capture=False,
        yes=False,
        dry_run=False,
        kill_interfering=False,
        scan_json=None,
        tui=False,
        report_fmt="html",
        report_out=None,
        webhook="",
    )


def main() -> None:
    app()


if __name__ == "__main__":
    main()
