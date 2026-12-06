```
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
║   JamFi v2.0 — Wi-Fi Recon & Resilience Suite      ║
║   by @mrdineshpathro · authorized auditing only    ║
╚════════════════════════════════════════════════════╝
```

# JamFi 2.0 — Wi-Fi Recon & Deauthentication-Resilience Suite

JamFi has evolved from a single-file `aireplay-ng` wrapper into a modular, multi-band **wireless reconnaissance and 802.11w (PMF) resilience auditing platform** for networks you own or have explicit written permission to test.

> **Why resilience auditing instead of "more jamming"?** Modern WPA3 and 802.11w Protected Management Frames (PMF) cause clients and APs to *ignore* unauthenticated deauth/disassoc frames. JamFi 2.0 discovers APs and clients accurately across 2.4/5/6 GHz, parses RSN capabilities, runs **bounded, allowlist-scoped** tests with an intelligent radio scheduler, measures real client **disconnect/reconnect latency and 4-way handshakes**, and produces actionable security reports.

---

## What's New in 2.0

### Fixed from v1.0
- **Scanner actually works:** v1.0 parsed the *station* block of `airodump-ng` CSV instead of the AP block (returning 0 networks). Now both APs and stations are parsed with `csv.reader`, including hidden SSIDs, unquoted commas in ESSIDs, trailing `Key` columns, encryption/cipher/auth, and client↔BSSID mapping.
- **No more channel thrashing:** v1.0 spawned one process per target all running `iwconfig channel` on the same NIC. Now a **per-adapter channel-dwell scheduler** sets the channel once, services all targets on that channel, weights dwell by client/data activity, and partitions bands/channels across multiple adapters.
- **Reliable monitor-mode lifecycle:** diffs `iw dev` before/after `airmon-ng start` (no blind `+ "mon"`), reuses pre-existing monitor interfaces without tearing them down, and restores managed mode via `ExitStack` + `atexit`.
- **Clean shutdown & pacing:** process-group isolation (`SIGINT → SIGTERM → SIGKILL` with bounded grace), no busy-loop on finite bursts, isolated `tempfile` scan directories (no stale `scan_results-01.csv` vs `-02.csv`).
- **Allowlist-first safety:** `auto_select_all` / `'all'` indiscriminate targeting is gone. Every test requires explicit BSSID/ESSID allowlists, hard denylist checks, authorization confirmation, and hard duration/packet ceilings.

### New Capabilities
- **Multi-band recon (2.4 / 5 / 6 GHz):** PHY discovery via `iw phy`, `--band abg`, and `<freqmhz>` netxml disambiguation (e.g. channel 37 on 6135 MHz = 6 GHz, not 5 GHz).
- **802.11w PMF & security profiling:** pure-Python RSN/WPA/WPS IE parser (`jamfi/capture/rsn.py`) detects MFPC/MFPR (`PMF Required` / `PMF Capable` / `No PMF`), WPA2/WPA3 transition, SAE, OWE, TKIP, WEP, Open, and WPS.
- **Live Scapy observer:** enriches beacons/probe responses with authoritative RSN bits, tracks client associations/probes/data activity, detects AP channel moves, and decodes **EAPOL M1–M4** key-info bits for validated 4-way handshake capture (scope-filtered PCAP).
- **Injection backends:** `aireplay-ng`, native **Scapy radiotap** crafting (broadcast or bidirectional client-targeted deauth/disassoc with configurable reason codes), and `mock`.
- **Resilience verdicts & early stop:** stops as soon as targets reach conclusive verdicts (+ settle grace) instead of flooding until killed; measures per-client reconnect latency.
- **Three interfaces:**
  1. **Rich CLI + live terminal dashboard** with dBm sparklines, PMB/security badges, adapter telemetry, and event feed.
  2. **Fullscreen Textual TUI** (`--tui`) with keyboard filtering, sorting, scope toggling, and client inspection.
  3. **Local Web Dashboard** (`jamfi web`) — FastAPI + WebSockets, zero external CDNs, channel congestion chart, station drawer, scope/authorization gating, and one-click report exports.
- **Reports & audit trail:** append-only JSONL + SQLite session index, shell hooks & webhooks on `handshake`/`session_finished`, and self-contained **HTML / Markdown / JSON / CSV** reports with severity-ranked findings, remediations, and XSS-safe ESSID escaping.
- **Hardware-free `--mock` mode:** full simulator bundled in the package so you can develop, demo, and run CI on any OS without root or Wi-Fi hardware.

---

## Installation

### 1. System dependencies (Kali Linux / Ubuntu / Debian)
```bash
sudo apt-get update
sudo apt-get install -y aircrack-ng iw wireless-tools python3-venv python3-pip
```

### 2. Install JamFi
```bash
git clone https://github.com/mrdineshpathro/JamFi.git
cd JamFi
python3 -m venv .venv
source .venv/bin/activate

# Core (CLI + Rich live UI + Scapy)
pip install -e .

# Everything (Web dashboard + Textual fullscreen TUI)
pip install -e ".[all]"

# Optional: generate a jamfi.toml config with profiles
jamfi init
```

For system-wide `sudo jamfi` convenience inside a venv:
```bash
sudo ln -sf "$PWD/.venv/bin/jamfi" /usr/local/bin/jamfi
```

---

## Quickstart — Try It With No Wi-Fi Card (`--mock`)

Every command runs in realistic simulation mode (no root, no `aircrack-ng`, works on macOS/Windows/Linux/CI):

```bash
# Preflight (informational in mock mode)
jamfi --mock check

# Multi-band AP + station table with vendors, sparklines, PMF badges
jamfi --mock scan --clients

# Fullscreen keyboard TUI
jamfi --mock scan --tui

# Allowlist-scoped resilience audit + HTML report
jamfi --mock audit --allow-essid 'HomeLab-*' --allow-essid 'Office*' -y --report html

# Live Web Dashboard demo (anonymous access allowed ONLY in --mock mode)
jamfi --mock web --host 0.0.0.0 --port 8765 --allow-anonymous-mock
```

In the mock lab you'll see three distinct real-world outcomes:
- **`HomeLab-2G` (WPA2, PMF Capable):** → **Partially Protected** — the legacy Apple client is forced to reconnect (handshake captured) while the PMF-negotiating randomized client stays connected.
- **`HomeLab-5G` & `HomeLab-6E` (WPA3, PMF Required):** → **Protected** — unauthenticated deauth is ignored.
- **`Office, Floor 2` (WPA2/WPA3 transition, WPS enabled):** → **Vulnerable** — the non-PMF Espressif IoT client disconnects and exposes a full 4-way handshake.

---

## Real Hardware Usage

### Guided wizard (upgrades v1.0's default flow)
```bash
sudo jamfi
# or backward-compatible:
sudo python3 JamFi.py
```

### 1. Preflight diagnostics
```bash
sudo jamfi check
sudo jamfi check --inject-test wlan0mon   # verify packet injection with aireplay-ng --test
```

### 2. Recon & filtering
```bash
# Scan all bands for 20s, show clients, save JSON
sudo jamfi scan -i wlan0 --band all --duration 20 --clients -o scan.json

# Live refreshing Rich table (enriches PMF from real beacons via Scapy)
sudo jamfi scan -i wlan0 --live --duration 30

# Fullscreen TUI explorer
sudo jamfi scan -i wlan0 --tui

# Filters: band, signal, security, substring
jamfi scan --from-file scan_results-01.csv --band 5 --min-signal -75 --security pmf-missing
```

### 3. Authorized resilience audit
```bash
# Single AP by BSSID (interactive confirmation prompts "YES"; use -y in scripts)
sudo jamfi audit -i wlan0 --allow-bssid 70:A7:41:12:34:56 --duration 60 --report html

# Multi-adapter band splitting: wlan0 + wlan1 never fight over channels
sudo jamfi audit -i wlan0 -i wlan1 --allow-essid 'HomeLab-*' --backend scapy --report html

# Target one specific station + capture scope-filtered PCAP & validate 4-way handshakes
sudo jamfi audit -i wlan0 --allow-bssid 70:A7:41:12:34:56 \
  --client F0:18:98:10:20:30 --handshake-capture --report markdown

# Dry-run: evaluate scan + scope policy without touching interfaces or sending frames
jamfi --mock audit --from-scan scan.json --allow-essid 'HomeLab-*' -y --dry-run
```

> If NetworkManager / `wpa_supplicant` keeps resetting your channel, stop them via your distro's network controls or pass `--kill-interfering` **only if you accept losing managed Wi-Fi** during the session. JamFi restores monitor-mode VIFs on exit; killed system services stay stopped until you restart them (`sudo systemctl start NetworkManager`).

### 4. Reports & session history
```bash
jamfi sessions
jamfi report sessions/audit-YYYYMMDDTHHMMSSZ-xxxxxx.jsonl --format html -o report.html
jamfi report scan.json --format csv -o inventory.csv
```

---

## Fullscreen TUI Keys (`--tui`)

| Key | Action |
|---|---|
| `↑` / `↓` | Move across access points |
| `Space` | Toggle highlighted BSSID in/out of allowlist scope |
| `Enter` | Show associated clients in side pane |
| `/` | Focus filter box (type ESSID/BSSID/vendor) |
| `Esc` | Return focus from filter to AP table |
| `s` | Cycle sort: Signal → Clients → Channel → ESSID |
| `a` | Start / stop audit (in `audit --tui`) |
| `r` | Re-scan (in `scan --tui`) |
| `q` | Quit (stops audit and restores Wi-Fi) |

---

## Web Dashboard (`jamfi web`)

```bash
sudo jamfi web                       # binds 127.0.0.1:8765 with a random per-launch token
sudo jamfi web --host 0.0.0.0 --port 8765
```

- **Authentication:** a random bearer token is printed at startup. Open `http://<host>:8765/?token=<TOKEN>` or paste the token into the unlock screen. `--allow-anonymous-mock` is honored **only** with `--mock`.
- **Active-test gating:** starting a test from the browser requires selecting allowlisted BSSIDs/ESSIDs, checking the ownership/authorization box, and typing `AUTHORIZE`. The server enforces hard limits (`≤ 3600s`, `≤ 100,000` packets/target) regardless of browser input.
- **Proxy-safe:** all browser calls use relative `/api/*` and `/ws` URLs, and no iframe-blocking headers are set.

---

## Understanding Resilience Verdicts

| Verdict | Meaning | Typical remediation |
|---|---|---|
| **Vulnerable** | Unauthenticated deauth/disassoc forced client reconnects (and possibly exposed a 4-way handshake). | Enable **802.11w PMF = Required** and WPA3; upgrade or segment legacy clients. |
| **Partially Protected** | PMF Capable/Optional (or WPA2/WPA3 transition): PMF clients stayed up, but non-PMF clients disconnected. | Move from PMF *Capable* to *Required*; isolate legacy IoT devices on a dedicated VLAN. |
| **Protected** | PMF Required (WPA3/OWE/802.11w) — spoofed management frames were ignored during bursts. | Keep PMF Required; prefer WPA3-only over transition mode. |
| **Inconclusive** | No associated clients, unknown channel, or no observed reconnect without confirmed PMF. | Re-test closer to the AP with active clients; verify driver injection (`jamfi check --inject-test`). |
| **N/A (Open/OWE)** | Open/OWE networks have no WPA authentication exchange to protect. | Encrypt open networks (WPA2/WPA3 or OWE) and enable client isolation. |

Passive recon also flags **Open**, **WEP** (critical), **WPA1/TKIP**, **WPS enabled**, **WPA2 without confirmed PMF**, **WPA2/WPA3 transition**, **hidden SSIDs**, and **client probe-history exposure**.

---

## Configuration (`jamfi.toml`)

`jamfi.toml` takes precedence over legacy `config.ini`. Sections: `[scan]`, `[audit]`, `[safety]`, `[ui]`, `[web]`, plus `[profiles.*]`:

```toml
[scan]
duration = 15
band = "all"          # all | 2.4 | 5 | 6
sort_by = "power"

[audit]
backend = "scapy"     # aireplay | scapy | mock
frame_type = "deauth" # deauth | disassoc
burst_packets = 32
dwell_ms = 350
max_duration = 60     # hard ceiling (seconds) — never infinite
max_packets_per_target = 2000
handshake_capture = false

[safety]
allow_bssids = ["70:A7:41:12:34:56"]
deny_bssids  = ["AA:BB:CC:00:00:99"]   # hard block — cannot be overridden

[profiles.lab-resilience]
[profiles.lab-resilience.audit]
burst_packets = 16
dwell_ms = 250
max_duration = 30
```

Use a profile with `jamfi --profile lab-resilience scan ...`. Set `oui_file = "/usr/share/wireshark/manuf"` (or an IEEE `oui.txt`) for full vendor resolution beyond the built-in database.

**Hooks & webhooks (CLI):**
```bash
sudo jamfi audit ... --webhook https://your-endpoint.example/hook
```
Fires JSON `POST`s on `handshake` and `session_finished`. `SessionStore` also supports `HookConfig.commands = {"on_handshake": "notify-send 'Handshake' {payload}"}`.

---

## Recommended USB Adapters & Chipsets

Built-in laptop Wi-Fi often has locked-down firmware for monitor/injection. For reliable Linux auditing, use a supported external adapter:

| Chipset | Example adapters | Bands | Linux driver | Notes |
|---|---|---|---|---|
| **MediaTek MT7612U** | Alfa AWUS036ACM | 2.4 / 5 GHz | In-kernel `mt76` (`mt76x2u`) | Excellent monitor + injection out of the box on Kali/Ubuntu |
| **MediaTek MT7921AU** | Alfa AWUS036AXML | 2.4 / 5 / 6 GHz (Wi-Fi 6E) | In-kernel `mt76` (`mt7921u`) | Best modern choice for 6 GHz recon (kernel ≥ 5.18; ≥ 6.x recommended) |
| **Atheros AR9271** | Alfa AWUS036NHA, TP-Link TL-WN722N v1 | 2.4 GHz only | In-kernel `ath9k_htc` | Rock-solid 2.4 GHz monitor/injection; no 5 GHz |
| **Intel `iwlwifi`** (built-in) | AX200 / AX210 / BE200 | 2.4 / 5 / 6 GHz | In-kernel `iwlwifi` | Monitor mode works; injection varies by firmware — always run `--inject-test` |
| **Realtek RTL8812AU / 8814AU** | Various AC1200/AC1900 dongles | 2.4 / 5 GHz | Out-of-tree `88XXau` | Requires DKMS driver (e.g. `aircrack-ng/rtl8812au`); VIF naming often differs (handled by JamFi's `iw dev` diff) |
| **Raspberry Pi onboard (`brcmfmac`)** | Pi 3/4/5 built-in | 2.4 / 5 GHz | `brcmfmac` + nexmon patch | Stock firmware generally lacks injection; use a USB MT76 adapter instead |

---

## Architecture

```text
jamfi/
├── cli.py                  # Typer CLI: wizard, check, scan, audit, report, sessions, web, init
├── config.py               # jamfi.toml + profiles + legacy config.ini loader + validation
├── system/
│   ├── privileges.py       # root / CAP_NET_ADMIN + CAP_NET_RAW checks
│   ├── interfaces.py       # `iw dev` / `iw phy` / `iwconfig` parsing, driver & band detection
│   ├── monitor.py          # MonitorSession (before/after VIF diff, restore, set_channel)
│   ├── preflight.py        # Binary/driver/conflict/injection diagnostics
│   └── process.py          # Process-group isolation & bounded teardown
├── capture/
│   ├── models.py           # AccessPoint, Client, SecurityProfile, ScanSnapshot, Band/PMF enums
│   ├── airodump.py         # Multi-band runner (temp dirs) + CSV & netxml parser
│   ├── rsn.py              # Pure-Python RSN/WPA/WPS IE & MFPC/MFPR parser
│   ├── oui.py              # Offline vendor DB + IEEE oui.txt / manuf loader + randomized-MAC flag
│   ├── sniffer.py          # Scapy LiveObserver: beacons, clients, channel moves, EAPOL M1–M4
│   └── mock.py             # Hardware-free scanner & 802.11w radio simulator
├── engine/
│   ├── scheduler.py        # Adaptive per-adapter channel-dwell scheduler
│   ├── actions.py          # AireplayBackend, ScapyBackend (radiotap), MockBackend
│   ├── verify.py           # Reconnect latency & resilience verdict classification
│   └── session.py          # AuditSession: multi-adapter partitioning, recovery, early stop
├── safety/policy.py        # Allowlist/denylist ScopePolicy, AuditBudget, confirmation
├── ui/
│   ├── live.py             # Rich tables, sparklines, badges, live audit dashboard
│   └── tui.py              # Optional Textual fullscreen keyboard TUI
├── reporting/
│   ├── store.py            # JSONL + SQLite session store + hooks/webhooks
│   └── report.py           # Findings engine + HTML / Markdown / JSON / CSV reports
└── web/
    ├── app.py              # FastAPI REST + WebSocket API, token auth, lifespan broadcaster
    └── static/             # Offline HTML/CSS/JS dashboard (no CDNs)
```

---

## Development & Testing

The entire test suite runs without root, wireless hardware, or `aircrack-ng`:

```bash
pip install -e ".[all,dev]"
pytest -q                 # 75 tests: parsers, RSN/PMF, OUI, monitor VIF diffing, scheduler,
                          # Scapy beacon/EAPOL dissection, end-to-end mock audits, CLI,
                          # headless Textual pilot, FastAPI REST/WS auth & path-traversal checks
ruff check jamfi tests JamFi.py
ruff format --check jamfi tests JamFi.py
mypy jamfi
```

CI (`.github/workflows/ci.yml`) runs lint, format check, mypy, pytest, and a mock CLI + HTML report smoke test across Python 3.10–3.13. See [`ROADMAP.md`](ROADMAP.md) for milestone mapping.

---

## Responsible Use & Disclaimer

JamFi is intended **exclusively for educational purposes, lab experimentation, and authorized wireless security assessments** on networks you own or have explicit written permission to test. Transmitting deauthentication frames against third-party networks disrupts communications and may be illegal in your jurisdiction. JamFi 2.0 enforces explicit allowlists, hard denylists, authorization confirmation, and bounded test budgets by design — never disable these controls to target networks outside your authorization.

## Author

[mrdineshpathro](https://github.com/mrdineshpathro) · [YouTube — @KaliKings](https://www.youtube.com/@KaliKings)
