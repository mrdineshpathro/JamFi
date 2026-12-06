"""Rich terminal rendering: banner, AP/client tables, signal sparklines, PMF & verdict badges."""

from __future__ import annotations

from typing import Any

from rich import box
from rich.console import Console, Group
from rich.panel import Panel
from rich.progress import BarColumn, Progress, TextColumn
from rich.table import Table
from rich.text import Text

from jamfi import __version__
from jamfi.capture.models import PMFMode, ScanSnapshot, SecurityProfile, SecurityType

SPARK_CHARS = "▁▂▃▄▅▆▇█"

BANNER = rf"""
╔════════════════════════════════════════════════════╗
║   ▄████████  ▄█     ▄██████▄     ▄████████         ║
║  ███    ███ ███    ███    ███   ███    ███         ║
║  ███    █▀  ███▌   ███    ███   ███    █▀          ║
║ ▄███▄▄▄     ███▌   ███    ███  ▄███▄▄▄             ║
║▀▀███▀▀▀     ███▌ ▀███████████ ▀▀███▀▀▀             ║
║  ███    █▄  ███    ███    ███   ███    █▄          ║
║  ███    ███ ███    ███    ███   ███    ███         ║
║  ██████████ █▀     ███    █▀    ██████████         ║
╠════════════════════════════════════════════════════╣
║   JamFi v{__version__} — Wi-Fi Recon & Resilience Suite     ║
║   by @mrdineshpathro · authorized auditing only    ║
╚════════════════════════════════════════════════════╝
"""


def print_banner(console: Console | None = None, *, animate: bool = False) -> None:
    console = console or Console()
    if animate and console.is_terminal:
        import time

        for line in BANNER.splitlines():
            console.print(line, style="bold cyan", highlight=False)
            time.sleep(0.012)
    else:
        console.print(BANNER, style="bold cyan", highlight=False)


def sparkline(history: list[int]) -> str:
    if not history:
        return ""
    vals = [max(-95, min(-25, v)) for v in history[-10:]]
    if len(set(vals)) == 1:
        return SPARK_CHARS[4] * len(vals)
    lo, hi = min(vals), max(vals)
    span = max(1, hi - lo)
    return "".join(SPARK_CHARS[min(7, int((v - lo) / span * 7))] for v in vals)


def format_signal(dbm: int | None, history: list[int] | None = None) -> Text:
    if dbm is None:
        return Text("—", style="dim")
    color = "bright_green" if dbm >= -55 else "green" if dbm >= -67 else "yellow" if dbm >= -78 else "red"
    bars = "▂▄▆█"[: 4 if dbm >= -55 else 3 if dbm >= -67 else 2 if dbm >= -78 else 1]
    txt = Text(f"{dbm:>4} {bars}", style=color)
    if history:
        txt.append(f" {sparkline(history)}", style="dim cyan")
    return txt


def pmf_badge(pmf: PMFMode | str) -> Text:
    mode = pmf if isinstance(pmf, PMFMode) else PMFMode(pmf)
    styles = {
        PMFMode.REQUIRED: ("PMF:Req", "bold black on green"),
        PMFMode.CAPABLE: ("PMF:Cap", "cyan"),
        PMFMode.DISABLED: ("No PMF ", "yellow"),
        PMFMode.UNKNOWN: ("PMF:?  ", "dim"),
    }
    label, style = styles[mode]
    return Text(label, style=style)


def security_badge(sec: SecurityProfile | dict[str, Any]) -> Text:
    if isinstance(sec, dict):
        sec = SecurityProfile.from_dict(sec)
    st = sec.security
    if st in {SecurityType.OPEN, SecurityType.WEP}:
        style = "bold red"
    elif st == SecurityType.OWE:
        style = "magenta"
    elif st == SecurityType.WPA3:
        style = "bold green"
    elif st == SecurityType.WPA2_WPA3:
        style = "green"
    elif st == SecurityType.WPA or sec.has_legacy:
        style = "bold yellow"
    else:
        style = "white"
    txt = Text(sec.summary() or "?", style=style)
    if sec.wps:
        txt.append(" [WPS!]", style="bold red")
    return txt


def verdict_badge(verdict: str, label: str | None = None) -> Text:
    styles = {
        "vulnerable": "bold white on red",
        "partially_protected": "bold black on yellow",
        "protected": "bold black on green",
        "not_applicable": "dim",
        "inconclusive": "magenta",
        "pending": "cyan",
    }
    labels = {
        "vulnerable": "VULNERABLE",
        "partially_protected": "PARTIAL PMF",
        "protected": "PROTECTED",
        "not_applicable": "N/A",
        "inconclusive": "INCONCLUSIVE",
        "pending": "testing…",
    }
    return Text(label or labels.get(verdict, verdict), style=styles.get(verdict, "white"))


def build_ap_table(
    snapshot: ScanSnapshot,
    *,
    sort_by: str = "power",
    show_verdicts: bool = False,
    results_by_bssid: dict[str, dict[str, Any]] | None = None,
    selected_bssids: set[str] | None = None,
) -> Table:
    results_by_bssid = results_by_bssid or {}
    has_results = show_verdicts or bool(results_by_bssid)
    table = Table(
        title=f"Access Points ({len(snapshot.aps)}) · {snapshot.interface or 'no iface'} · {snapshot.timestamp}",
        box=box.SIMPLE_HEAVY,
        header_style="bold cyan",
        expand=True,
        title_style="bold",
    )
    table.add_column("#", justify="right", style="dim", width=3)
    table.add_column("ESSID", min_width=16, overflow="ellipsis", no_wrap=True)
    table.add_column("BSSID", style="cyan", no_wrap=True)
    table.add_column("Vendor", overflow="ellipsis", max_width=18)
    table.add_column("Band/Ch", no_wrap=True)
    table.add_column("Signal", no_wrap=True)
    table.add_column("Cli", justify="right", width=4)
    table.add_column("Security", no_wrap=True)
    table.add_column("PMF", no_wrap=True)
    if has_results:
        table.add_column("Verdict", no_wrap=True)

    for idx, ap in enumerate(snapshot.sorted_aps(sort_by)):
        name = Text(ap.display_essid)
        if selected_bssids and ap.bssid in selected_bssids:
            name = Text("▸ " + ap.display_essid, style="bold bright_cyan")
        elif ap.hidden:
            name.style = "italic dim"
        ch = f"{ap.band.value}G/{ap.channel}" if ap.channel else f"{ap.band.value}G/?"
        row: list[Any] = [
            str(idx),
            name,
            ap.bssid,
            ap.vendor or "—",
            ch,
            format_signal(ap.power_dbm, ap.signal_history),
            str(len(ap.client_macs)) if ap.client_macs else "0",
            security_badge(ap.security),
            pmf_badge(ap.security.pmf),
        ]
        if has_results:
            res = results_by_bssid.get(ap.bssid)
            if res:
                v = res.get("verdict", "pending")
                badge = verdict_badge(v, res.get("verdict_label"))
                if res.get("handshake_clients"):
                    badge.append(" 🔑", style="bold yellow")
                row.append(badge)
            else:
                row.append(Text("—", style="dim"))
        table.add_row(*row)
    return table


def build_clients_table(snapshot: ScanSnapshot) -> Table:
    table = Table(
        title=f"Stations / Clients ({len(snapshot.clients)})",
        box=box.SIMPLE_HEAVY,
        header_style="bold magenta",
        expand=True,
    )
    for col in ("MAC", "Vendor", "Associated AP", "Signal", "Pkts", "Client PMF", "Probed ESSIDs"):
        table.add_column(col, overflow="ellipsis")
    clients = sorted(
        snapshot.clients.values(), key=lambda c: c.power_dbm if c.power_dbm is not None else -100, reverse=True
    )
    for cli in clients:
        ap = snapshot.aps.get(cli.bssid) if cli.bssid else None
        assoc = f"{ap.display_essid} ({ap.bssid[-8:]})" if ap else (cli.bssid or "(not associated)")
        pmf = "Yes" if cli.pmf_capable else ("No" if cli.pmf_capable is False else "?")
        table.add_row(
            cli.mac + (" [R]" if cli.randomized_mac else ""),
            cli.vendor or "—",
            assoc,
            format_signal(cli.power_dbm),
            str(cli.packets),
            pmf,
            ", ".join(cli.probed_essids) or "—",
        )
    return table


def build_audit_dashboard(
    snapshot: ScanSnapshot,
    state: dict[str, Any],
    *,
    sort_by: str = "power",
) -> Group:
    results = {r["bssid"]: r for r in state.get("results", [])}
    table = build_ap_table(snapshot, sort_by=sort_by, show_verdicts=True, results_by_bssid=results)

    elapsed = state.get("elapsed_s", 0.0)
    remaining = state.get("remaining_s", 0.0)
    total = elapsed + remaining if (elapsed + remaining) > 0 else 1.0
    progress = Progress(
        TextColumn("[bold]Time[/]"),
        BarColumn(bar_width=24),
        TextColumn(f"{elapsed:5.1f}s / {total:5.1f}s"),
        TextColumn(f"· Packets: [bold yellow]{state.get('total_packets_sent', 0)}[/]"),
        expand=True,
    )

    from rich.markup import escape as rich_escape

    adapters = state.get("scheduler", {}).get("adapters", [])
    ad_lines: list[str] = []
    for ad in adapters:
        flag = " [red]DEGRADED[/]" if ad.get("degraded") else ""
        ad_lines.append(
            f" {rich_escape(str(ad['name']))} → ch [bold cyan]{ad.get('current_channel') or '?'}[/] "
            f"({rich_escape(str(ad.get('current_band')))}) · hops {ad.get('hops', 0)} · "
            f"bursts {ad.get('bursts', 0)} · pkts {ad.get('packets_sent', 0)}{flag}"
        )
    ad_txt = Text.from_markup("\n".join(ad_lines) if ad_lines else " No active adapters")

    recent = state.get("recent_events", [])[-6:]
    ev_txt = Text()
    interesting = [
        e for e in recent if e["kind"] in {"disconnect", "reassoc", "handshake", "verdict", "adapter_warning", "info"}
    ][-5:]
    for ev in interesting:
        style = {
            "disconnect": "red",
            "reassoc": "yellow",
            "handshake": "bold green",
            "verdict": "bold cyan",
            "adapter_warning": "bold red",
        }.get(ev["kind"], "dim")
        target = ev.get("bssid") or ev.get("adapter") or ""
        extra = ev.get("client_mac") or ev.get("label") or ev.get("message") or ""
        ev_txt.append(f"  {ev.get('ts', '')[11:19]}  {ev['kind']:<15} {target} {extra}\n", style=style)
    if not interesting:
        ev_txt.append("  Waiting for disconnect / reconnect / handshake events…", style="dim")

    footer = Panel(
        Group(progress, ad_txt, Text("Recent:", style="bold"), ev_txt),
        title=f"[bold]Audit {state.get('session_id')}[/] · status=[bold]{state.get('status')}[/] · Ctrl+C to stop & restore Wi-Fi",
        border_style="cyan",
    )
    return Group(table, footer)
