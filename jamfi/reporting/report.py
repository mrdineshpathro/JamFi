"""Security findings engine and JSON / CSV / Markdown / self-contained HTML audit reports."""

from __future__ import annotations

import csv
import html
import io
import json
from dataclasses import asdict, dataclass
from typing import Any

from jamfi import __version__

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


@dataclass
class Finding:
    severity: str
    title: str
    bssid: str
    essid: str
    detail: str
    remediation: str

    def to_dict(self) -> dict[str, str]:
        return asdict(self)


def build_findings(doc: dict[str, Any]) -> list[Finding]:
    findings: list[Finding] = []
    snap = doc.get("snapshot", {})
    aps = snap.get("aps", [])
    clients = snap.get("clients", [])
    results = {r["bssid"]: r for r in doc.get("results", [])}

    for ap in aps:
        bssid = ap.get("bssid", "")
        essid = ap.get("display_essid") or ap.get("essid") or "<hidden>"
        sec = ap.get("security", {})
        sec_type = sec.get("security", "UNKNOWN")
        pmf = sec.get("pmf", "unknown")
        verdict = results.get(bssid, {}).get("verdict")

        if verdict == "vulnerable":
            findings.append(
                Finding(
                    "high",
                    "Deauthentication-vulnerable network",
                    bssid,
                    essid,
                    "Unauthenticated deauthentication/disassociation frames forced client reconnects during testing.",
                    "Enable 802.11w Protected Management Frames (PMF = Required) and WPA3; upgrade or isolate legacy clients.",
                )
            )
        elif verdict == "partially_protected":
            findings.append(
                Finding(
                    "high",
                    "Partial PMF protection (optional/transition mode)",
                    bssid,
                    essid,
                    "PMF-negotiating clients stayed connected, but non-PMF clients were disconnected and reauthenticated.",
                    "Switch PMF from Capable/Optional to Required; place legacy IoT clients on a segmented VLAN with client isolation.",
                )
            )
        elif verdict == "protected":
            findings.append(
                Finding(
                    "info",
                    "Deauthentication protection verified",
                    bssid,
                    essid,
                    "Unauthenticated management frames were ignored (802.11w PMF required).",
                    "Keep 802.11w PMF Required enabled and prefer WPA3-only over transition mode where supported.",
                )
            )

        if sec_type == "OPEN":
            findings.append(
                Finding(
                    "high",
                    "Unencrypted open wireless network",
                    bssid,
                    essid,
                    "Traffic is unencrypted at Layer 2; any nearby receiver can observe unprotected payloads.",
                    "Use WPA2/WPA3-Personal or OWE (Enhanced Open) for guest access with client isolation.",
                )
            )
        elif sec_type == "WEP":
            findings.append(
                Finding(
                    "critical",
                    "Deprecated WEP encryption",
                    bssid,
                    essid,
                    "WEP uses broken RC4 key scheduling and is trivially compromised.",
                    "Replace WEP immediately with WPA2-AES (CCMP) or WPA3-SAE; retire unsupported hardware.",
                )
            )
        elif sec_type == "WPA" or sec.get("has_legacy"):
            findings.append(
                Finding(
                    "high",
                    "Legacy WPA/TKIP enabled",
                    bssid,
                    essid,
                    f"Legacy cipher/security detected ({sec_type}: {', '.join(sec.get('ciphers', []))}).",
                    "Disable TKIP and WPA1 mixed mode; enforce WPA2-CCMP/GCMP or WPA3 only.",
                )
            )

        if sec.get("wps"):
            findings.append(
                Finding(
                    "medium",
                    "WPS enabled",
                    bssid,
                    essid,
                    "Wi-Fi Protected Setup is advertised by this access point.",
                    "Disable WPS (both PIN and push-button) in the access point configuration.",
                )
            )

        if sec_type in {"WPA2", "WPA2/WPA3"} and pmf in {"disabled", "unknown"} and verdict is None:
            findings.append(
                Finding(
                    "medium",
                    "802.11w PMF not confirmed required",
                    bssid,
                    essid,
                    f"PMF state is '{pmf}' on a {sec_type} network; stations may accept spoofed management frames.",
                    "Enable Management Frame Protection (802.11w / PMF) in Required mode.",
                )
            )

        if sec_type == "WPA2/WPA3" and verdict is None:
            findings.append(
                Finding(
                    "low",
                    "WPA2/WPA3 transition mode",
                    bssid,
                    essid,
                    "Transition mode permits WPA2 connections and downgrade exposure.",
                    "Move to WPA3-only once all authorized clients support SAE.",
                )
            )

        if ap.get("hidden"):
            findings.append(
                Finding(
                    "low",
                    "Hidden SSID in use",
                    bssid,
                    essid,
                    "Cloaked SSIDs are disclosed by client probe requests and add no meaningful secrecy.",
                    "Broadcast the SSID normally and rely on WPA3/PMF plus strong passphrases.",
                )
            )

    probed = sorted({e for c in clients for e in c.get("probed_essids", []) if e})
    if probed:
        findings.append(
            Finding(
                "info",
                "Client preferred-network probes observed",
                "-",
                f"{len(probed)} probed SSID(s)",
                f"Nearby stations advertised saved network names: {', '.join(probed[:8])}.",
                "Disable auto-join for open/public networks on managed devices and clear unused saved profiles.",
            )
        )

    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f.severity, 9), f.bssid))
    return findings


def render_json(doc: dict[str, Any]) -> str:
    out = dict(doc)
    out["findings"] = [f.to_dict() for f in build_findings(doc)]
    out["generator"] = f"JamFi {__version__}"
    return json.dumps(out, indent=2, ensure_ascii=False)


def render_csv(doc: dict[str, Any]) -> str:
    buf = io.StringIO()
    writer = csv.writer(buf)
    results = {r["bssid"]: r for r in doc.get("results", [])}
    writer.writerow(
        [
            "BSSID",
            "ESSID",
            "Vendor",
            "Band",
            "Channel",
            "Power_dBm",
            "Clients",
            "Security",
            "Ciphers",
            "PMF",
            "WPS",
            "In_Scope",
            "Verdict",
            "Packets_Sent",
            "Reconnects",
            "Mean_Reconnect_s",
            "Handshake_Captured",
        ]
    )
    for ap in doc.get("snapshot", {}).get("aps", []):
        sec = ap.get("security", {})
        res = results.get(ap.get("bssid"), {})
        writer.writerow(
            [
                ap.get("bssid", ""),
                ap.get("display_essid", ""),
                ap.get("vendor") or "",
                ap.get("band_label", ""),
                ap.get("channel") or "",
                ap.get("power_dbm") if ap.get("power_dbm") is not None else "",
                ap.get("client_count", len(ap.get("client_macs", []))),
                sec.get("security", ""),
                "|".join(sec.get("ciphers", [])),
                sec.get("pmf", ""),
                sec.get("wps", False),
                bool(res),
                res.get("verdict", "not_tested"),
                res.get("packets_sent", ""),
                res.get("reconnect_count", ""),
                res.get("mean_reconnect_s") if res.get("mean_reconnect_s") is not None else "",
                bool(res.get("handshake_clients")),
            ]
        )
    return buf.getvalue()


def render_markdown(doc: dict[str, Any]) -> str:
    findings = build_findings(doc)
    snap = doc.get("snapshot", {})
    results = doc.get("results", [])
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    lines = [
        f"# JamFi {__version__} — Wi-Fi Resilience Audit Report",
        "",
        f"- **Session:** `{doc.get('session_id', 'unknown')}`",
        f"- **Started:** {doc.get('started_at', snap.get('timestamp', '?'))}",
        f"- **Mode:** {'Simulation (mock)' if doc.get('mock') else 'Live radio'}",
        f"- **APs discovered:** {snap.get('ap_count', len(snap.get('aps', [])))} | "
        f"**Clients:** {snap.get('client_count', 0)} | **Targets tested:** {len(results)}",
        "- **Findings:** "
        + ", ".join(f"{k.upper()}: {v}" for k, v in sorted(counts.items(), key=lambda kv: SEVERITY_ORDER[kv[0]])),
        "",
        "> **Authorization:** This report covers only explicitly allowlisted BSSIDs/ESSIDs supplied by the operator.",
        "",
        "## Target Resilience Results",
        "",
        "| ESSID | BSSID | Ch | Security | PMF | Verdict | Packets | Reconnects | Avg Reconnect (s) | Handshake |",
        "|---|---|---|---|---|---|---:|---:|---:|---|",
    ]
    if not results:
        lines.append("| _(no active resilience tests run — passive recon session)_ | | | | | | | | | |")
    for r in results:
        ess = str(r.get("essid") or "<hidden>").replace("|", "\\|")
        lines.append(
            f"| {ess} | `{r.get('bssid')}` | {r.get('channel') or '?'} | {r.get('security', '')} | "
            f"{r.get('pmf', '')} | **{r.get('verdict_label', r.get('verdict'))}** | {r.get('packets_sent', 0)} | "
            f"{r.get('reconnect_count', 0)} | {r.get('mean_reconnect_s') if r.get('mean_reconnect_s') is not None else '—'} | "
            f"{'Yes' if r.get('handshake_clients') else 'No'} |"
        )

    lines += ["", "## Security Findings & Remediations", ""]
    for i, f in enumerate(findings, 1):
        lines += [
            f"### {i}. [{f.severity.upper()}] {f.title}",
            f"- **Target:** {f.essid} (`{f.bssid}`)",
            f"- **Detail:** {f.detail}",
            f"- **Remediation:** {f.remediation}",
            "",
        ]
    if not findings:
        lines += ["No notable configuration findings in discovered networks.", ""]

    lines += [
        "## Discovered Access Points",
        "",
        "| ESSID | BSSID | Vendor | Band | Ch | dBm | Clients | Security | PMF |",
        "|---|---|---|---|---:|---:|---:|---|---|",
    ]
    for ap in snap.get("aps", []):
        sec = ap.get("security", {})
        ess = str(ap.get("display_essid", "")).replace("|", "\\|")
        lines.append(
            f"| {ess} | `{ap.get('bssid')}` | {ap.get('vendor') or '—'} | {ap.get('band_label')} | "
            f"{ap.get('channel') or '?'} | {ap.get('power_dbm') if ap.get('power_dbm') is not None else '—'} | "
            f"{ap.get('client_count', 0)} | {sec.get('security')} | {sec.get('pmf')} |"
        )
    lines += ["", "---", f"_Generated by JamFi {__version__} — authorized wireless auditing only._", ""]
    return "\n".join(lines)


def render_html(doc: dict[str, Any]) -> str:
    e = lambda s: html.escape(str(s if s is not None else ""))  # noqa: E731
    findings = build_findings(doc)
    snap = doc.get("snapshot", {})
    results = doc.get("results", [])
    counts: dict[str, int] = {k: 0 for k in SEVERITY_ORDER}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1

    result_rows = ""
    for r in results:
        v = r.get("verdict", "pending")
        notes = "<br>".join(e(n) for n in r.get("notes", []))
        result_rows += (
            f"<tr><td><strong>{e(r.get('essid') or '<hidden>')}</strong><div class='mono muted'>{e(r.get('bssid'))}</div></td>"
            f"<td>{e(r.get('channel') or '?')}</td><td>{e(r.get('security', ''))}</td><td>{e(r.get('pmf', ''))}</td>"
            f"<td><span class='badge v-{e(v)}'>{e(r.get('verdict_label', v))}</span></td>"
            f"<td class='num'>{int(r.get('packets_sent', 0))}</td><td class='num'>{int(r.get('reconnect_count', 0))}</td>"
            f"<td class='num'>{e(r.get('mean_reconnect_s') if r.get('mean_reconnect_s') is not None else '—')}</td>"
            f"<td>{'✅ Captured' if r.get('handshake_clients') else '—'}</td><td class='muted'>{notes}</td></tr>"
        )
    if not results:
        result_rows = (
            "<tr><td colspan='10' class='muted'>Passive recon session — no active resilience tests executed.</td></tr>"
        )

    finding_cards = ""
    for f in findings:
        finding_cards += (
            f"<div class='finding sev-{e(f.severity)}'><div class='finding-head'>"
            f"<span class='badge sev-{e(f.severity)}'>{e(f.severity.upper())}</span>"
            f"<strong>{e(f.title)}</strong><span class='mono muted'>{e(f.essid)} · {e(f.bssid)}</span></div>"
            f"<p>{e(f.detail)}</p><p class='fix'><strong>Remediation:</strong> {e(f.remediation)}</p></div>"
        )
    if not finding_cards:
        finding_cards = "<p class='muted'>No notable configuration findings detected.</p>"

    ap_rows = ""
    for ap in snap.get("aps", []):
        sec = ap.get("security", {})
        pmf = sec.get("pmf", "unknown")
        pwr = ap.get("power_dbm")
        ap_rows += (
            f"<tr><td>{e(ap.get('display_essid'))}</td><td class='mono'>{e(ap.get('bssid'))}</td>"
            f"<td>{e(ap.get('vendor') or '—')}</td><td>{e(ap.get('band_label'))}</td><td class='num'>{e(ap.get('channel') or '?')}</td>"
            f"<td class='num'>{e(pwr if pwr is not None else '—')}</td><td class='num'>{int(ap.get('client_count', 0))}</td>"
            f"<td>{e(sec.get('security'))}</td><td><span class='badge pmf-{e(pmf)}'>{e(sec.get('pmf_label', pmf))}</span></td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>JamFi Audit Report — {e(doc.get("session_id", "session"))}</title>
<style>
:root {{ --bg:#0b1020; --panel:#131b30; --border:#24304d; --text:#e6ecf7; --muted:#8fa0bf; --accent:#38bdf8; }}
* {{ box-sizing:border-box; }}
body {{ margin:0; font-family:Inter,ui-sans-serif,system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }}
header {{ padding:28px 32px; background:linear-gradient(135deg,#101a35,#0d1426); border-bottom:1px solid var(--border); }}
h1 {{ margin:0 0 6px; font-size:26px; }} h2 {{ font-size:19px; margin:0 0 14px; }}
.sub {{ color:var(--muted); font-size:14px; }}
main {{ max-width:1240px; margin:0 auto; padding:24px 32px 60px; }}
.kpis {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:12px; margin:22px 0; }}
.kpi {{ background:var(--panel); border:1px solid var(--border); border-radius:12px; padding:14px 16px; }}
.kpi .val {{ font-size:26px; font-weight:700; }} .kpi .lbl {{ color:var(--muted); font-size:12px; text-transform:uppercase; letter-spacing:.06em; }}
section {{ background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:22px; }}
table {{ width:100%; border-collapse:collapse; font-size:13px; }}
th {{ text-align:left; color:var(--muted); font-weight:600; padding:9px 10px; border-bottom:1px solid var(--border); cursor:pointer; }}
td {{ padding:10px; border-bottom:1px solid #1b2540; vertical-align:top; }}
tr:hover td {{ background:#17223c; }}
.num {{ text-align:right; font-variant-numeric:tabular-nums; }}
.mono {{ font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }}
.muted {{ color:var(--muted); }}
.badge {{ display:inline-block; padding:2px 9px; border-radius:999px; font-size:11px; font-weight:700; white-space:nowrap; }}
.v-vulnerable,.sev-critical,.sev-high {{ background:#451a25; color:#fda4af; border:1px solid #9f1239; }}
.v-partially_protected,.sev-medium {{ background:#422006; color:#fcd34d; border:1px solid #a16207; }}
.v-protected,.pmf-required {{ background:#052e2b; color:#5eead4; border:1px solid #0f766e; }}
.pmf-capable,.sev-low {{ background:#172554; color:#93c5fd; border:1px solid #1d4ed8; }}
.sev-info,.v-not_applicable,.v-inconclusive,.v-pending,.pmf-unknown {{ background:#1e293b; color:#cbd5e1; border:1px solid #475569; }}
.pmf-disabled {{ background:#422006; color:#fdba74; border:1px solid #c2410c; }}
.finding {{ border:1px solid var(--border); border-left-width:4px; border-radius:10px; padding:12px 16px; margin-bottom:10px; background:#10182c; }}
.finding.sev-critical,.finding.sev-high {{ border-left-color:#f43f5e; }}
.finding.sev-medium {{ border-left-color:#f59e0b; }}
.finding.sev-low,.finding.sev-info {{ border-left-color:#38bdf8; }}
.finding-head {{ display:flex; gap:10px; align-items:center; flex-wrap:wrap; }}
.finding p {{ margin:6px 0 0; font-size:13px; }} .fix {{ color:#a7f3d0; }}
.notice {{ font-size:12px; color:#cbd5e1; background:#172554; border:1px solid #1d4ed8; border-radius:10px; padding:10px 14px; margin-top:12px; }}
@media print {{ body {{ background:#fff; color:#111; }} section,.kpi {{ break-inside:avoid; }} }}
</style></head><body>
<header>
  <h1>⚡ JamFi {e(__version__)} — Wi-Fi Resilience Audit Report</h1>
  <div class="sub">Session <span class="mono">{e(doc.get("session_id"))}</span> · {e(doc.get("started_at", snap.get("timestamp", "")))} ·
  {"Simulation (mock)" if doc.get("mock") else "Live radio"} · Scope: {e(", ".join(doc.get("allowlist", [])) or "passive recon")}</div>
  <div class="notice">Authorized use only: active deauthentication tests ran exclusively against operator-allowlisted BSSIDs/ESSIDs with bounded duration and packet budgets.</div>
</header>
<main>
  <div class="kpis">
    <div class="kpi"><div class="val">{int(snap.get("ap_count", 0))}</div><div class="lbl">Access Points</div></div>
    <div class="kpi"><div class="val">{int(snap.get("client_count", 0))}</div><div class="lbl">Stations Seen</div></div>
    <div class="kpi"><div class="val">{len(results)}</div><div class="lbl">Targets Tested</div></div>
    <div class="kpi"><div class="val" style="color:#fda4af">{counts["critical"] + counts["high"]}</div><div class="lbl">Critical / High</div></div>
    <div class="kpi"><div class="val" style="color:#fcd34d">{counts["medium"]}</div><div class="lbl">Medium</div></div>
    <div class="kpi"><div class="val" style="color:#5eead4">{counts["low"] + counts["info"]}</div><div class="lbl">Low / Info</div></div>
  </div>
  <section><h2>Target Resilience Results</h2><div style="overflow-x:auto"><table data-sortable>
    <thead><tr><th>Network</th><th>Ch</th><th>Security</th><th>PMF</th><th>Verdict</th><th class="num">Packets</th><th class="num">Reconnects</th><th class="num">Avg Reconnect (s)</th><th>4-Way Handshake</th><th>Notes</th></tr></thead>
    <tbody>{result_rows}</tbody></table></div></section>
  <section><h2>Security Findings &amp; Remediations ({len(findings)})</h2>{finding_cards}</section>
  <section><h2>Discovered Access Points</h2><div style="overflow-x:auto"><table data-sortable>
    <thead><tr><th>ESSID</th><th>BSSID</th><th>Vendor</th><th>Band</th><th class="num">Ch</th><th class="num">dBm</th><th class="num">Clients</th><th>Security</th><th>PMF</th></tr></thead>
    <tbody>{ap_rows}</tbody></table></div></section>
</main>
<script>
document.querySelectorAll('table[data-sortable] th').forEach((th, idx) => {{
  th.addEventListener('click', () => {{
    const tbody = th.closest('table').querySelector('tbody');
    const asc = th.dataset.asc !== 'true'; th.dataset.asc = String(asc);
    [...tbody.rows].sort((a, b) => {{
      const x = a.cells[idx].innerText.trim(), y = b.cells[idx].innerText.trim();
      const nx = parseFloat(x), ny = parseFloat(y);
      const cmp = (!isNaN(nx) && !isNaN(ny)) ? nx - ny : x.localeCompare(y);
      return asc ? cmp : -cmp;
    }}).forEach(r => tbody.appendChild(r));
  }});
}});
</script>
</body></html>"""


def render_report(doc: dict[str, Any], fmt: str = "html") -> str:
    key = fmt.lower()
    if key == "json":
        return render_json(doc)
    if key == "csv":
        return render_csv(doc)
    if key in {"md", "markdown"}:
        return render_markdown(doc)
    if key == "html":
        return render_html(doc)
    raise ValueError(f"Unsupported report format: {fmt} (choose html, markdown, json, csv)")


def write_report(doc: dict[str, Any], fmt: str, output: str) -> str:
    from pathlib import Path

    content = render_report(doc, fmt)
    Path(output).parent.mkdir(parents=True, exist_ok=True)
    Path(output).write_text(content, encoding="utf-8")
    return output
