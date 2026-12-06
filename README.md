<div align="center">

# ⚡ JamFi 2.0

### 🛰️ Multi-Band Wi-Fi Reconnaissance & 802.11w Resilience Auditing Suite

*See every band. Understand every protection. Prove whether your Wi-Fi holds up.*

[![CI](https://github.com/mrdineshpathro/JamFi/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/mrdineshpathro/JamFi/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/mrdineshpathro/JamFi?display_name=tag&color=0ea5e9&label=release)](https://github.com/mrdineshpathro/JamFi/releases)
[![Python](https://img.shields.io/badge/python-3.10%20–%203.13-34d399?logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/platform-Kali%20%7C%20Ubuntu%20%7C%20Debian-c084fc?logo=linux&logoColor=white)](https://www.kali.org/)
[![License](https://img.shields.io/badge/license-MIT-fbbf24)](LICENSE)

[✨ Features](#-feature-highlights) · [📦 Install](#-installation) · [🚀 Quick Start](#-quick-start--no-wi-fi-card-needed) · [🖥️ Interfaces](#-three-ways-to-use-jamfi) · [📊 Verdicts](#-understanding-resilience-verdicts) · [📶 Adapters](#-recommended-usb-adapters) · [⚙️ Config](#-configuration--profiles)

</div>

---

> [!IMPORTANT]
> 🛡️ **Authorized use only.** JamFi is built for networks **you own** or have **explicit written permission** to test. Active tests are **allowlist-scoped**, require explicit confirmation, and enforce hard **time & packet budgets**.

JamFi has evolved from a single-file `aireplay-ng` wrapper into a complete **wireless reconnaissance and deauthentication-resilience platform**. Instead of blindly flooding channels, JamFi discovers APs and clients across **2.4 / 5 / 6 GHz**, parses **802.11w Protected Management Frames (PMF)**, schedules radios intelligently, measures real **disconnect → reconnect latency & 4-way handshakes**, and generates **actionable audit reports**.

<details>
<summary>📟 <b>View the retro terminal banner</b></summary>

```text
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

</details>

---

## 🆚 v1.0 → v2.0 at a Glance

| Capability | 🕰️ v1.0 | ⚡ v2.0 |
|---|:---:|:---:|
| **AP & client discovery** | ❌ Parsed wrong CSV block (returned 0 APs) | ✅ Full AP + station tables, hidden SSIDs & commas |
| **Frequency bands** | ⚠️ 2.4 GHz only | ✅ 2.4 / 5 / 6 GHz with `iw phy` + netxml disambiguation |
| **Multi-target radio control** | ❌ Processes fought over 1 NIC channel | ✅ Weighted channel-dwell scheduler + multi-adapter split |
| **802.11w / WPA3 awareness** | ❌ None | ✅ Live RSN IE parsing: **PMF Required / Capable / Disabled** |
| **Test outcome** | ❌ Blind infinite packet flood | ✅ Reconnect latency + 🔑 4-way handshake proof + early stop |
| **Injection engines** | `aireplay-ng` only | `aireplay-ng` + native **Scapy radiotap** + `mock` |
| **Interfaces** | Plain text prompts | 💻 Rich live CLI · 🧭 Textual TUI · 🌐 Web dashboard |
| **Reports** | Timestamp + `'Broadcast'` CSV line | 📑 HTML / Markdown / JSON / CSV + JSONL/SQLite + webhooks |
| **Safety guardrails** | ⚠️ `auto_select_all` / `'all'` | 🔐 Allowlist-first, hard denylists, confirmation & budgets |
| **Try without hardware** | ❌ Required root + Wi-Fi NIC | ✅ Full `--mock` lab anywhere (macOS / Windows / Linux / CI) |

---

## ✨ Feature Highlights

| | |
|---|---|
| 🛰️ **Multi-Band Recon**<br>Discover APs across **2.4, 5 & 6 GHz**, group mesh/dual-band BSSIDs, map associated stations & probe histories, and inspect channel congestion. | 🛡️ **802.11w PMF Intelligence**<br>Pure-Python RSN/WPA/WPS parser detects **MFPC/MFPR**, WPA3-SAE, OWE, transition mode, TKIP, WEP, Open & WPS — live from real beacons. |
| 🧠 **Adaptive Radio Engine**<br>Group targets by channel, set frequency **once per hop**, weight dwell by client/data activity, split bands across USB adapters & auto-recover drops. | 🎯 **Proof, Not Guesswork**<br>Broadcast or bidirectional client-targeted deauth/disassoc; measure **time-to-reconnect**, validate **EAPOL M1–M4**, and stop early once verdicts settle. |
| 🏭 **OUI Vendor Lookup**<br>Built-in vendor database (Ubiquiti, TP-Link, Apple, Espressif & more) + IEEE `oui.txt` / Wireshark `manuf` loader + 🎲 randomized-MAC flagging. | 🌐 **Live Web Dashboard**<br>FastAPI + WebSockets with zero external CDNs: scope chips, sparklines, SVG congestion chart, station drawer & 1-click report downloads. |
| 📑 **Board-Ready Reports**<br>Self-contained **HTML** (sortable & printable), **Markdown**, **JSON** & **CSV** with severity-ranked findings, concrete remediations & XSS-safe escaping. | 🔐 **Allowlist-First Safety**<br>Explicit BSSID/ESSID allowlists, unoverrideable denylists, typed `YES` / `AUTHORIZE` confirmation & hard duration/packet ceilings. |

> [!TIP]
> 💡 **Why resilience auditing beats "more jamming":** WPA3 and 802.11w PMF-required networks **ignore** unauthenticated deauth frames. JamFi tells you *which* networks and clients are actually protected — and why the others aren't.

---

## 📦 Installation

### 1️⃣ System packages (Kali / Ubuntu / Debian)

```bash
sudo apt-get update
sudo apt-get install -y aircrack-ng iw wireless-tools python3-venv python3-pip
```

### 2️⃣ Install JamFi in a virtual environment

```bash
git clone https://github.com/mrdineshpathro/JamFi.git
cd JamFi
python3 -m venv .venv
source .venv/bin/activate

# 💻 Core: CLI + Rich live UI + Scapy engine
pip install -e .

# 🌐 Everything: adds Web Dashboard + fullscreen Textual TUI
pip install -e ".[all]"

# ⚙️ Optional: generate jamfi.toml with ready-made profiles
jamfi init
```

<details>
<summary>🔗 <b>Optional: run <code>sudo jamfi</code> from anywhere</b></summary>

```bash
sudo ln -sf "$PWD/.venv/bin/jamfi" /usr/local/bin/jamfi
```

</details>

---

## 🚀 Quick Start — No Wi-Fi Card Needed!

Every command supports **`--mock`** mode: no root, no `aircrack-ng`, no adapter required. Perfect for demos, learning & CI.

```bash
# 🩺 Preflight diagnostics
jamfi --mock check

# 🛰️ Live-style AP + station tables with vendors, sparklines & PMF badges
jamfi --mock scan --clients

# 🧭 Fullscreen keyboard TUI
jamfi --mock scan --tui

# 🎯 Allowlist-scoped resilience test + self-contained HTML report
jamfi --mock audit --allow-essid 'HomeLab-*' --allow-essid 'Office*' -y --report html

# 🌐 Interactive Web Dashboard demo (anonymous access works ONLY with --mock)
jamfi --mock web --host 0.0.0.0 --port 8765 --allow-anonymous-mock
```

**🧪 What you'll see in the built-in mock lab:**

| 🎯 Target | 🔒 Configuration | 📊 Result | 💡 Why |
|---|---|---|---|
| `HomeLab-2G` | WPA2 · **PMF Capable** | 🟡 **Partially Protected** 🔑 | Legacy client drops & exposes a 4-way handshake; PMF client stays up |
| `Office, Floor 2` | WPA2/WPA3 transition · WPS | 🔴 **Vulnerable** 🔑 | Non-PMF Espressif IoT client is forced to reconnect |
| `HomeLab-5G` & `HomeLab-6E` | WPA3 · **PMF Required** | 🟢 **Protected** | Spoofed deauth frames are ignored as designed |

---

## 📡 Real Hardware Workflow

### 🧭 Guided Wizard (upgrades `sudo python3 JamFi.py`)

```bash
sudo jamfi
# Backward-compatible launcher also works:
sudo python3 JamFi.py
```

### 1️⃣ Preflight & injection check 🩺

```bash
sudo jamfi check
sudo jamfi check --inject-test wlan0mon   # verify packet injection via aireplay-ng --test
```

### 2️⃣ Scan, filter & explore 🔎

```bash
# Scan all bands for 20s, show stations, save JSON inventory
sudo jamfi scan -i wlan0 --band all --duration 20 --clients -o scan.json

# Live Rich table — enriches PMF from real beacons via Scapy
sudo jamfi scan -i wlan0 --live --duration 30

# Fullscreen TUI explorer
sudo jamfi scan -i wlan0 --tui

# Offline filtering of saved airodump CSV / JSON
jamfi scan --from-file scan_results-01.csv --band 5 --min-signal -75 --security pmf-missing
```

### 3️⃣ Run an authorized resilience audit 🎯

```bash
# Single AP by BSSID (prompts for YES interactively; -y for scripts)
sudo jamfi audit -i wlan0 --allow-bssid 70:A7:41:12:34:56 --duration 60 --report html

# Dual-adapter band splitting — wlan0 & wlan1 never fight over channels
sudo jamfi audit -i wlan0 -i wlan1 --allow-essid 'HomeLab-*' --backend scapy --report html

# Target one station + save scope-filtered PCAP & validate 4-way handshakes
sudo jamfi audit -i wlan0 --allow-bssid 70:A7:41:12:34:56 \
  --client F0:18:98:10:20:30 --handshake-capture --report markdown

# Dry-run: evaluate scan + scope policy without touching radios
jamfi --mock audit --from-scan scan.json --allow-essid 'HomeLab-*' -y --dry-run
```

> [!WARNING]
> 📴 **Interfering network services:** NetworkManager / `wpa_supplicant` can reset channels mid-capture. Pass `--kill-interfering` **only** if you accept losing managed Wi-Fi during the session. JamFi always restores monitor VIFs on exit; restart networking afterward with `sudo systemctl start NetworkManager`.

### 4️⃣ Browse sessions & export reports 📑

```bash
jamfi sessions
jamfi report sessions/audit-YYYYMMDDTHHMMSSZ-xxxxxx.jsonl --format html -o report.html
jamfi report scan.json --format csv -o inventory.csv
```

---

## 🖥️ Three Ways to Use JamFi

### 💻 1. Rich CLI & Live Terminal Dashboard
Color-coded security & PMF badges · dBm bar meters + `▁▂▃▄▅▆▇█` signal sparklines · live adapter telemetry · real-time event feed · JSON/CSV stdout modes for scripting.

### 🧭 2. Fullscreen Textual TUI (`--tui`)

| ⌨️ Key | ✨ Action |
|:---:|---|
| `↑` / `↓` | Navigate discovered access points |
| `Space` | ➕/➖ Toggle highlighted BSSID in allowlist scope |
| `Enter` | 👥 Inspect associated clients in the side pane |
| `/` | 🔍 Focus filter box (ESSID / BSSID / vendor) |
| `Esc` | ↩️ Jump back from filter to the AP table |
| `s` | 🔃 Cycle sort: Signal → Clients → Channel → ESSID |
| `a` | ▶️ / ⏹️ Start or stop audit (in `audit --tui`) |
| `r` | 🔄 Re-scan (in `scan --tui`) |
| `q` | 🚪 Quit — stops audit & restores Wi-Fi |

### 🌐 3. Local Web Dashboard (`jamfi web`)

```bash
sudo jamfi web                          # 🔐 127.0.0.1:8765 + random per-launch token
sudo jamfi web --host 0.0.0.0 --port 8765
```

- 🔑 **Token-gated by default:** open `http://<host>:8765/?token=<TOKEN>` or paste the token into the unlock screen. `--allow-anonymous-mock` is honored **only** in `--mock` mode.
- 🛡️ **Server-enforced arming:** requires allowlisted targets + authorization checkbox + typed `AUTHORIZE`, with hard server caps (`≤ 3600s`, `≤ 100,000` pkts/target).
- 🔌 **Proxy & container friendly:** relative `/api/*` & `/ws` URLs — no hardcoded `localhost`, no iframe-blocking headers.

---

## 📊 Understanding Resilience Verdicts

| 🚦 Verdict | 🧠 What it means | 🛠️ Recommended fix |
|---|---|---|
| 🔴 **Vulnerable** | Spoofed management frames forced client reconnects (and may have exposed a 4-way handshake). | Enable **802.11w PMF = Required** + WPA3; upgrade or isolate legacy clients. |
| 🟡 **Partially Protected** | PMF Capable / transition mode: PMF clients stayed connected, but non-PMF clients dropped. | Switch PMF from *Capable* to *Required*; segment legacy IoT onto a dedicated VLAN. |
| 🟢 **Protected** | PMF Required (WPA3 / OWE / 802.11w): unauthenticated deauth frames were ignored. | Keep PMF Required on; prefer WPA3-only over transition mode. |
| 🟣 **Inconclusive** | No associated clients, unknown channel, or no reconnect without confirmed PMF. | Test closer to the AP with active clients; verify `--inject-test`. |
| ⚪ **N/A (Open/OWE)** | No WPA authentication exchange exists to protect. | Encrypt open networks (WPA2/WPA3 or OWE) + enable client isolation. |

**🕵️ Passive findings also catch:** 🚨 WEP (critical) · 🔓 Open Wi-Fi · ⚠️ WPA1 / TKIP · 📴 WPS enabled · 🧩 WPA2 without confirmed PMF · 🔀 WPA2/WPA3 transition · 🙈 Hidden SSIDs · 📢 Client probe-history leaks.

---

## ⚙️ Configuration & Profiles

`jamfi.toml` takes precedence over legacy `config.ini`. Run `jamfi init` to generate the full commented template.

```toml
[scan]
duration = 15
band = "all"            # all | 2.4 | 5 | 6
sort_by = "power"       # power | clients | channel | essid

[audit]
backend = "scapy"       # aireplay | scapy | mock
frame_type = "deauth"   # deauth | disassoc
burst_packets = 32
dwell_ms = 350
max_duration = 60       # ⏱️ hard ceiling (seconds) — never infinite
max_packets_per_target = 2000
handshake_capture = false

[safety]
allow_bssids = ["70:A7:41:12:34:56"]
deny_bssids  = ["AA:BB:CC:00:00:99"]   # 🚫 hard block — never overridden

[profiles.lab-resilience]
[profiles.lab-resilience.audit]
burst_packets = 16
dwell_ms = 250
max_duration = 30
```

```bash
# 🎛️ Use a named profile
sudo jamfi --profile lab-resilience audit -i wlan0 -y --report html

# 🔔 Fire JSON webhooks on handshake capture & session completion
sudo jamfi audit ... --webhook https://your-endpoint.example/hook
```

> [!TIP]
> 🏷️ Set `oui_file = "/usr/share/wireshark/manuf"` (or an IEEE `oui.txt`) in `jamfi.toml` for full vendor resolution beyond the built-in database.

---

## 📶 Recommended USB Adapters

Built-in laptop Wi-Fi often blocks raw injection in firmware. For reliable Linux auditing, use a supported external adapter:

| ⭐ | 🧩 Chipset | 📡 Example Adapters | 🌈 Bands | 🐧 Linux Driver | 📝 Notes |
|:---:|---|---|---|---|---|
| 🥇 | **MediaTek MT7921AU** | Alfa AWUS036AXML | 2.4 / 5 / **6 GHz** | In-kernel `mt76` (`mt7921u`) | Best modern pick for Wi-Fi 6E recon (kernel ≥ 6.x recommended) |
| 🥈 | **MediaTek MT7612U** | Alfa AWUS036ACM | 2.4 / 5 GHz | In-kernel `mt76` (`mt76x2u`) | Excellent monitor + injection out of the box on Kali/Ubuntu |
| 👍 | **Atheros AR9271** | Alfa AWUS036NHA · TL-WN722N **v1** | 2.4 GHz | In-kernel `ath9k_htc` | Rock-solid 2.4 GHz; no 5 GHz |
| ⚠️ | **Intel `iwlwifi`** | AX200 / AX210 / BE200 (built-in) | 2.4 / 5 / 6 GHz | In-kernel `iwlwifi` | Monitor works; injection varies by firmware — test first |
| 🔧 | **Realtek RTL8812AU/AC** | Various AC1200 dongles | 2.4 / 5 GHz | Out-of-tree DKMS (`88XXau`) | Needs DKMS driver; VIF renames handled by JamFi's `iw dev` diff |
| 🚫 | **RPi onboard `brcmfmac`** | Raspberry Pi 3/4/5 built-in | 2.4 / 5 GHz | `brcmfmac` | Stock firmware lacks injection — use a USB MT76 adapter |

---

<details>
<summary>🏗️ <b>Project Architecture</b></summary>

```text
jamfi/
├── cli.py                  # 🖥️ Typer CLI: wizard, check, scan, audit, report, sessions, web, init
├── config.py               # ⚙️ jamfi.toml + profiles + legacy config.ini loader + validation
├── system/                 # 🐧 Linux integration
│   ├── privileges.py       #    root / CAP_NET_ADMIN + CAP_NET_RAW checks
│   ├── interfaces.py       #    iw dev / iw phy / iwconfig parsing, driver & band detection
│   ├── monitor.py          #    MonitorSession (VIF diff, guaranteed restore, set_channel)
│   ├── preflight.py        #    Binary/driver/conflict/injection diagnostics
│   └── process.py          #    Process-group isolation & bounded teardown
├── capture/                # 🛰️ Discovery & dissection
│   ├── models.py           #    AccessPoint, Client, SecurityProfile, ScanSnapshot
│   ├── airodump.py         #    Multi-band runner + CSV & Kismet netxml parser
│   ├── rsn.py              #    Pure-Python RSN/WPA/WPS IE & MFPC/MFPR parser
│   ├── oui.py              #    Offline vendor DB + IEEE oui.txt / manuf + randomized MACs
│   ├── sniffer.py          #    Scapy LiveObserver: beacons, clients, EAPOL M1–M4
│   └── mock.py             #    Hardware-free scanner & 802.11w radio simulator
├── engine/                 # 🧠 Smart radio & verification
│   ├── scheduler.py        #    Adaptive per-adapter channel-dwell scheduler
│   ├── actions.py          #    AireplayBackend, ScapyBackend (radiotap), MockBackend
│   ├── verify.py           #    Reconnect latency & resilience verdict classification
│   └── session.py          #    AuditSession: multi-adapter split, recovery, early stop
├── safety/policy.py        # 🔐 Allowlist/denylist ScopePolicy, AuditBudget, confirmation
├── ui/                     # 🎨 Terminal interfaces
│   ├── live.py             #    Rich tables, sparklines, badges, live audit dashboard
│   └── tui.py              #    Fullscreen Textual keyboard TUI
├── reporting/              # 📑 Persistence & deliverables
│   ├── store.py            #    JSONL + SQLite session store + hooks/webhooks
│   └── report.py           #    Findings engine + HTML / Markdown / JSON / CSV reports
└── web/                    # 🌐 Live browser console
    ├── app.py              #    FastAPI REST + WebSocket API, token auth, broadcaster
    └── static/             #    Offline HTML/CSS/JS dashboard (zero CDNs)
```

</details>

---

## 🧪 Development & Testing

The entire suite runs **without root, Wi-Fi hardware, or `aircrack-ng`**:

```bash
pip install -e ".[all,dev]"

pytest -q                                # ✅ 75 hardware-free tests
ruff check jamfi tests JamFi.py          # 🔍 Lint
ruff format --check jamfi tests JamFi.py # 🎨 Format check
mypy jamfi                               # 🧬 Static types (0 issues across 32 files)
```

🤖 **GitHub Actions CI** runs lint, format, mypy, pytest, and a mock CLI + HTML report smoke test across **Python 3.10, 3.11, 3.12 & 3.13**. See [`ROADMAP.md`](ROADMAP.md) for milestone mapping.

---

## ⚖️ Responsible Use & Disclaimer

> [!WARNING]
> JamFi is provided **exclusively for education, lab experimentation, and authorized wireless security assessments**. Transmitting deauthentication frames against third-party networks disrupts communications and may be **illegal** in your jurisdiction. Never bypass JamFi's allowlist, denylist, confirmation, or budget controls to target networks outside your authorization. The author assumes no liability for misuse.

---

<div align="center">

### 👤 Author

Crafted with ⚡ by **[mrdineshpathro](https://github.com/mrdineshpathro)**

⭐ If JamFi helps your lab or security practice, star the repo on GitHub!

</div>
