# JamFi 2.0 Roadmap — From Deauth Wrapper to Wi-Fi Recon & Resilience Suite

> **Status (v2.0.0): ✅ All milestones M1–M4 and Phase 5 implemented.**
> - **M1 (Solid Core):** `jamfi/capture/airodump.py`, `jamfi/engine/scheduler.py`, `jamfi/system/monitor.py`, `jamfi/system/process.py`, `jamfi/cli.py`, `jamfi/safety/policy.py`, `jamfi/capture/mock.py`
> - **M2 (Smart Recon & Live UI):** `jamfi/capture/rsn.py`, `jamfi/capture/oui.py`, `jamfi/capture/sniffer.py`, `jamfi/ui/live.py`, `jamfi/ui/tui.py`
> - **M3 (Smart Engine):** `jamfi/engine/actions.py` (aireplay + Scapy + mock), `jamfi/engine/verify.py`, `jamfi/engine/session.py` (multi-adapter partitioning, adapter recovery, early stop)
> - **M4 (Reports & Dashboard):** `jamfi/reporting/store.py` (JSONL + SQLite + hooks/webhooks), `jamfi/reporting/report.py` (HTML/MD/JSON/CSV + findings/remediation), `jamfi/web/` (FastAPI + WS + offline static UI), `jamfi.toml` profiles
> - **Phase 5 (Quality/CI):** 75 hardware-free tests in `tests/`, Ruff + Mypy clean, `.github/workflows/ci.yml` (Python 3.10–3.13)
>
> **Scope:** Authorized wireless security auditing and resilience testing on networks you own or have explicit written permission to test.

## Vision

Evolve JamFi from a ~300-line single-file wrapper around `aircrack-ng` into **JamFi 2.0**: an accurate, multi-band Wi-Fi reconnaissance and deauthentication-resilience auditing toolkit with a smart radio scheduler, live terminal UI, PMF (802.11w) awareness, and exportable audit reports.

**Core principle:** *More powerful ≠ more packets.* Modern WPA3 and 802.11w (Protected Management Frames) networks ignore unauthenticated deauth frames. Real power comes from:
1. Seeing accurately across 2.4 / 5 / 6 GHz, including clients and security capabilities.
2. Using radio time intelligently instead of letting processes fight over one channel.
3. Measuring *whether* a network resists deauthentication (client disconnect + reconnect timing) and reporting actionable fixes.

---

## Phase 0 — Fix What Is Broken in v1.0 (Do This First)

Before adding features, five defects in `JamFi.py` block reliability:

1. **Scanner parses the wrong CSV section (`scan_networks`, lines 98–114)**
   - `reading` starts `False` and only flips to `True` *after* the first blank line. In `airodump-ng` CSV output, the **AP table comes before** the first blank line and the **Station (client) table comes after** — and station rows have 7 columns, failing `len(fields) > 13`. Result: `networks` is empty on standard scans.
   - **Fix:** Parse both sections properly using `csv.reader` (handles commas in ESSIDs). Capture AP fields (BSSID, channel, Privacy, Cipher, Auth, Power, beacons, data, ESSID including hidden `<length: N>`) *and* Station fields (client MAC ↔ associated BSSID, power, probed ESSIDs).
2. **Processes fight over a single radio (`multi_threaded_jamming` + `deauth_attack`, lines 124–166)**
   - One process per target all call `iwconfig <mon> channel <ch>` on the *same* interface. A single NIC transmits on one channel at a time, so processes thrash the channel and most frames go out on the wrong channel.
   - **Fix:** Replace per-target processes with a **channel-dwell scheduler**: group targets by channel/frequency, set the channel once, run actions for all targets on that channel, dwell ~200–500 ms, then hop.
3. **Monitor-mode bring-up assumes `<iface>mon` (`start_monitor_mode`, lines 72–77)**
   - Output and return codes are discarded; renamed or already-monitor interfaces fail silently.
   - **Fix:** Snapshot `iw dev` before/after `airmon-ng start` to discover the real monitor interface, detect existing monitor interfaces, check for NetworkManager/`wpa_supplicant` conflicts (`airmon-ng check` — only kill with user consent), and restore original state on exit (`finally` + `atexit` + `SIGTERM`).
4. **Shutdown and retry loops are fragile (`signal_handler`, `auto_resume_attack`)**
   - Custom `SIGINT` handler swallows `KeyboardInterrupt`, making `except KeyboardInterrupt` blocks dead code. With finite `deauth_packets > 0`, a successful `aireplay-ng` exit loops immediately with **zero sleep** (100% CPU + channel thrashing). Child subprocesses can outlive workers.
   - **Fix:** Run child tools in their own process group (`start_new_session=True`) or track `Popen` handles, terminate them on stop, add pacing between finite bursts, and use bounded `join(timeout)` → `terminate()` → `kill()`.
5. **Scan artifacts, config, and docs**
   - Stale `scan_results-01.csv` causes `airodump-ng` to write `-02.csv` on later runs while the code still reads `-01.csv`. Cleanup ignores `.kismet.csv`, `.netxml`, `.cap`.
     → Use `tempfile.TemporaryDirectory()` per scan and read the actual emitted file(s).
   - `requirements.txt` lists `configparser` (already Python 3 stdlib — remove it).
   - README says `wifi_jammer.py`; actual file is `JamFi.py`.
   - `log_attacks` writes `'Broadcast'` once at selection time and is skipped entirely when `'all'` is chosen → log actual bursts/outcomes in structured JSONL.

**Exit criteria:** Scans reliably list real APs + clients across runs; multi-target mode no longer thrashes channels; Ctrl+C always restores managed Wi-Fi within ~2 seconds.

---

## Phase 1 — Architecture, Real CLI & Authorization Guardrails

### Target package layout
```text
pyproject.toml                 # pip-installable; `jamfi` console script
jamfi/
  __main__.py
  cli.py                       # Typer/Click subcommands + interactive wizard fallback
  config.py                    # jamfi.toml (legacy config.ini loader) + validation
  system/
    privileges.py              # root / CAP_NET_ADMIN + CAP_NET_RAW check
    interfaces.py              # `iw`/`iwconfig` discovery, PHY bands & channels, driver info
    monitor.py                 # safe monitor-mode lifecycle & conflict checks
    preflight.py               # binary checks + `aireplay-ng --test` injection check
  capture/
    models.py                  # AccessPoint, Client, SecurityProfile dataclasses
    airodump.py                # multi-band runner + CSV/netxml parser
    sniffer.py                 # optional Scapy 802.11 IE/RSN/EAPOL parser
  engine/
    scheduler.py               # per-adapter channel-dwell scheduler
    deauth.py                  # broadcast / client-targeted deauth & disassoc actions
    verify.py                  # disconnect / reconnect / EAPOL handshake observation
  safety/
    policy.py                  # allowlist/denylist, confirmation, time & packet budgets
  ui/
    live.py                    # Rich live table + optional Textual TUI
  reporting/
    session.py                 # JSONL / SQLite event store
    report.py                  # JSON / CSV / Markdown / HTML audit reports
tests/
  fixtures/                    # recorded airodump CSV/netxml/pcap samples (no hardware needed)
```

### CLI subcommands
```bash
sudo jamfi check                                  # preflight: tools, drivers, monitor + injection test
sudo jamfi scan -i wlan0 --band all --duration 20 --clients --json
sudo jamfi audit -i wlan0 --allow-bssid AA:BB:CC:DD:EE:FF [--client MAC] --duration 60
sudo jamfi report session.jsonl --format html -o report.html
sudo jamfi                                        # guided interactive mode (today's flow, upgraded)
sudo jamfi scan --mock tests/fixtures/scan-01.csv # hardware-free dev/demo mode
```

### Allowlist-first safety model
- **Replace `auto_select_all` / `'all'` attacking** with explicit target scope (`--allow-bssid`, `--allow-essid`, or `scope.toml`) plus an explicit confirmation screen.
- **Hard denylist** (`deny_bssid`) that can never be overridden at runtime.
- **Session budgets:** max duration and max packet count per target.
- **Structured audit trail:** timestamp, interface, target BSSID/client, channel, frame type/count, observed effect.

---

## Phase 2 — Recon & Intelligence (10x More Informative)

1. **Multi-band discovery (2.4 / 5 / 6 GHz)**
   - Query `iw phy` for supported bands/channels; pass `--band abg` (or explicit channel lists) to `airodump-ng` so 5/6 GHz APs are no longer invisible. Respect DFS/regulatory channels.
2. **Client-aware targeting**
   - Show associated clients per AP, client signal, data rate, and unassociated clients' probed ESSIDs.
   - Support AP-broadcast vs single-client (`-c <mac>`) tests and compare effectiveness.
3. **PMF (802.11w) & security capability detection**
   - Parse RSN IEs (via Scapy or `airodump-ng` netxml) → classify Open / OWE / WEP / WPA / WPA2 / WPA2-WPA3 transition / WPA3-only, TKIP vs CCMP/GCMP, WPS flag, and **PMF Capable (MFPC) vs PMF Required (MFPR)**.
   - Warn upfront when classic deauth will be ignored due to PMF-required protection instead of flooding pointlessly.
4. **OUI vendor lookup & AP grouping**
   - Map BSSIDs/client MACs to manufacturers (router/AP vs IoT/phone). Detect randomized client MACs (locally administered bit).
   - Group BSSIDs by ESSID (mesh / multi-AP deployments) and dual-band siblings.
5. **Filtering, sorting & congestion view**
   - Filter by band, channel, ESSID regex, vendor, security, min signal; sort by signal/client count/last seen. Show per-channel AP & client density.

---

## Phase 3 — Smarter Engine & Hardware Power

1. **Multi-adapter orchestration**
   - Assign roles across adapters: e.g. `wlan0` = passive scanner (2.4/5 GHz), `wlan1` = active test radio, `wlan2` = dedicated capture. Eliminate channel-hopping blind spots when a second USB NIC is present.
   - Per-adapter health checks and recovery if a USB adapter drops or monitor VIF disappears.
2. **Adaptive channel scheduler**
   - Weight dwell time by target priority and observed client activity; skip idle channels; re-acquire channel if an AP moves.
   - Native Scapy frame-injection backend alongside `aireplay-ng` (configurable reason codes, deauth vs disassoc, precise burst timing).
3. **Outcome verification instead of blind infinite floods**
   - Controlled burst → listen for client deauth/disassoc, reassociation, and WPA 4-way EAPOL frames → record **time-to-reconnect** and whether the client stayed connected.
   - Stop early once the test question is answered; classify target as **Vulnerable / Partially protected (per-client PMF) / Protected**.
4. **Authorized handshake capture & validation (lab scope)**
   - Save ring-buffered `.pcap` for in-scope BSSIDs; detect complete EAPOL M1–M4 sequences live and export validated captures for password-policy audits.

---

## Phase 4 — UX, Reporting & Extensibility

1. **Live Terminal UI**
   - `rich` live sortable table: ESSID, BSSID, vendor, band/ch, dBm sparkline, clients, encryption + PMF badge, beacons/data rate, last-seen age.
   - Status footer: adapter state, current channel, hop rate, packets sent, reconnect events.
   - Optional full-screen `textual` TUI for keyboard-driven target selection and start/stop.
2. **One-click Audit Reports (HTML / Markdown / JSON)**
   - Scope & methodology, AP/client inventory, security findings (Open/WEP/TKIP/WPS/missing PMF), per-target resilience verdict + reconnect timings, and concrete remediation (enable 802.11w PMF required / WPA3, disable WPS, retire TKIP).
3. **Optional Local Web Dashboard**
   - FastAPI + WebSocket live AP/client explorer, channel congestion chart, session controls, report download.
   - Token-authenticated; loopback by default (bind `0.0.0.0` with relative `/api` + `/ws` paths when running behind a proxy/preview).
4. **Profiles & hooks**
   - Named profiles in `jamfi.toml` (`passive-recon`, `lab-resilience`, `dual-adapter`).
   - Event hooks (`on_ap_seen`, `on_client_reconnected`, `on_handshake_captured`) → shell command / webhook.

---

## Phase 5 — Testing, CI & Distribution

- **Hardware-free test suite (`pytest`):** golden CSV/netxml/pcap fixtures covering hidden SSIDs, commas in ESSIDs, 5/6 GHz entries, WPA3/PMF flags, station↔BSSID mapping, scheduler dwell logic (mocked subprocess/time).
- **`--mock` / `--dry-run` mode:** run the full CLI and live UI on any OS without root or Wi-Fi hardware (also enables demos in cloud sandboxes).
- **GitHub Actions CI:** `ruff` lint/format, `mypy` typing, `pytest` across Python 3.10–3.13.
- **Packaging & docs:** `pyproject.toml` entry point, `.gitignore` (`*.log`, `*.pcap`/`*.cap`, `scan_results-*`, `deauth_log.csv`, `.venv/`), Kali/Ubuntu setup guide, recommended adapter/chipset matrix (e.g., MediaTek mt76 vs Realtek monitor/injection quirks).

---

## Suggested Milestones

| Milestone | Contents | Why it matters |
|---|---|---|
| **M1 — v1.1 Solid Core** | Phase 0 bug fixes + modular package + CLI (`check`/`scan`/`audit`) + allowlist safety + fixture tests & `--mock` mode | Turns a currently broken scanner and channel-thrashing loop into a dependable, testable base |
| **M2 — v1.5 Smart Recon & Live UI** | Multi-band scan, client mapping, OUI vendors, PMF/WPA3 detection, Rich live table | Immediately feels 10x more capable and surfaces what today's script hides |
| **M3 — v2.0 Smart Engine** | Adaptive dwell scheduler, multi-adapter roles, Scapy backend, disconnect/reconnect + handshake verification | Real performance and measurable resilience verdicts instead of blind flooding |
| **M4 — v2.1 Reports & Dashboard** | HTML/Markdown audit reports, profiles/hooks, optional FastAPI live dashboard | Makes results presentable to clients, classes, and lab stakeholders |

**Recommended starting point:** **Milestone M1**, quickly followed by M2's live scanner + PMF badges (highest visible payoff for the least effort).
